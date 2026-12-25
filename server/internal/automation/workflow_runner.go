package automation

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/notifications"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func init() {
	registerScheduleOwner((*Runner).workflowOwnsSchedule)
	registerJobGuard((*Runner).checkWorkflowChild)
	registerSchedule((*Runner).scheduleWorkflows)
}

type workflowPayload struct {
	RunID         string `json:"workflow_run_id"`
	NodeID        int    `json:"workflow_node_id"`
	Action        string `json:"action"`
	ConfigVersion int64  `json:"config_version"`
}

func (run *WorkflowRun) step(nodeID int) *WorkflowStep {
	for i := len(run.Steps) - 1; i >= 0; i-- {
		if run.Steps[i].NodeID == nodeID {
			return &run.Steps[i]
		}
	}
	return nil
}

func (run *WorkflowRun) appendStep(n WorkflowNode) *WorkflowStep {
	run.Steps = append(run.Steps, WorkflowStep{NodeID: n.ID, Kind: n.Kind, State: "pending"})
	return &run.Steps[len(run.Steps)-1]
}

func (run WorkflowRun) finishable() bool {
	return run.State == "running" || run.State == "held" || run.State == "paused" || run.State == "failed" || run.State == "blocked"
}

func (r *Runner) checkWorkflowChild(ctx context.Context, j store.Job) error {
	if j.Kind != "certificates" && j.Kind != "deployments" {
		return nil
	}
	var payload workflowPayload
	if err := json.Unmarshal(j.Payload, &payload); err != nil {
		return err
	}
	if payload.RunID == "" {
		if payload.Action == "test" || payload.Action == "cancel" || payload.Action == "revoke" {
			return nil
		}
		id := j.ResourceID
		if j.Kind == "deployments" {
			o, err := r.Store.Object(ctx, id)
			if err != nil {
				return err
			}
			var d DeploymentData
			if err = json.Unmarshal(o.Data, &d); err != nil {
				return err
			}
			id = d.CertificateID
		}
		var active bool
		if err := r.Store.DB.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM certificate_workflow_runs WHERE active_certificate=?)", id).Scan(&active); err != nil {
			return err
		}
		if active {
			return store.ErrResourceBusy
		}
		return nil
	}
	run, err := r.workflowRun(ctx, payload.RunID)
	if err != nil {
		return err
	}
	step := run.step(run.Current)
	if run.State != "running" || run.Current != payload.NodeID || run.ownerID != j.OwnerID || step == nil || step.JobID != j.ID || j.Submission == nil || j.Submission.Token || j.Submission.DomainID != "" {
		return store.ErrCancelled
	}
	v, err := r.workflowVersion(ctx, run.WorkflowID)
	if err != nil {
		return err
	}
	n := v.Definition.node(run.Current)
	if v.State != "published" || v.Version != run.Version || v.CertificateID != run.CertificateID {
		return store.ErrConflict
	}
	cert, err := r.validateWorkflow(ctx, v)
	if err != nil {
		return err
	}
	if j.Kind == "deployments" {
		if n.Kind != "deploy" || j.ResourceID != n.TargetID || cert.Fingerprint != run.fingerprint || payload.Action != "deploy" {
			return store.ErrConflict
		}
	} else if j.ResourceID != run.CertificateID || !((n.Kind == "renew" && payload.Action == "renew") || (n.Kind == "issue" && payload.Action == "execute")) || cert.Fingerprint != run.fingerprint && len(j.Checkpoint) == 0 {
		return store.ErrConflict
	}
	return nil
}

func (r *Runner) notifyWorkflow(ctx context.Context, run *WorkflowRun, n WorkflowNode, failed bool) error {
	if _, err := r.workflowObject(ctx, n.TargetID, "notification_channels", n.TargetVersion); err != nil {
		return err
	}
	event, title := "certificate.workflow", "证书流程已到达通知节点"
	if failed {
		event, title = "certificate.workflow.failed", "证书流程需要处理"
	}
	// Retries after a crash reuse the same event key. Only IDs are sent, never
	// provider messages, account data, certificate material or deployment details.
	key := fmt.Sprintf("workflow:%s:%d:%d:%d", run.ID, run.Current, n.ID, len(run.Steps))
	return r.Store.EnqueueNotification(ctx, key, n.TargetID, notifications.Message{Event: event, Title: title, Body: fmt.Sprintf("版本 %d，节点 #%d，执行编号 %s", run.Version, run.Current, run.ID), ResourceID: run.CertificateID, Data: map[string]any{"workflow_id": run.WorkflowID, "run_id": run.ID, "node_id": run.Current}})
}

func (r *Runner) stopWorkflow(ctx context.Context, run *WorkflowRun, v WorkflowVersion, state, message string) error {
	n := v.Definition.node(run.Current)
	step := run.step(n.ID)
	if step == nil {
		step = run.appendStep(n)
	}
	run.State = state
	step.State = state
	step.Message = message
	if state != "blocked" && n.OnFailure != 0 {
		notify := v.Definition.node(n.OnFailure)
		if err := r.notifyWorkflow(ctx, run, notify, true); err != nil {
			return err
		}
		alert := run.appendStep(notify)
		alert.State = "succeeded"
		alert.Message = "失败通知已入队"
	}
	return r.saveWorkflowRun(ctx, run)
}

// A tick either records a durable checkpoint or observes a child. Waiting for a
// time, receipt or operator never occupies a worker lease or database transaction.
func (r *Runner) advanceWorkflow(ctx context.Context, run WorkflowRun) error {
	v, err := r.workflowVersion(ctx, run.WorkflowID)
	if err != nil {
		return err
	}
	n := v.Definition.node(run.Current)
	if n.ID == 0 {
		return store.ErrConflict
	}
	keys := []string{"workflow:" + run.CertificateID, "object:" + run.CertificateID}
	if n.TargetID != "" {
		keys = append(keys, "object:"+n.TargetID)
	}
	if n.OnFailure != 0 {
		keys = append(keys, "object:"+v.Definition.node(n.OnFailure).TargetID)
	}
	release, err := r.Store.LockResources(ctx, keys)
	if err != nil {
		return err
	}
	defer release()
	current, err := r.workflowRun(ctx, run.ID)
	if err != nil {
		return err
	}
	if current.Revision != run.Revision || current.State != "running" {
		return nil
	}
	run = current
	p, err := r.workflowPrincipal(ctx, run.ownerID)
	if err != nil || v.State != "published" || run.Version != v.Version || v.CertificateID != run.CertificateID {
		return r.stopWorkflow(ctx, &run, v, "blocked", "提交权限或流程版本已变更")
	}
	cert, err := r.validateWorkflow(ctx, v)
	if err != nil {
		return r.stopWorkflow(ctx, &run, v, "blocked", "资源或核验策略已变更，请取消后重新发布")
	}
	step := run.step(n.ID)
	if cert.Fingerprint != run.fingerprint && !(step != nil && step.JobID != "" && (n.Kind == "issue" || n.Kind == "renew")) {
		return r.stopWorkflow(ctx, &run, v, "blocked", "证书代次已改变，请核对后重新发布")
	}
	if step == nil || step.State == "failed" {
		step = run.appendStep(n)
	}
	next := n.Next
	switch n.Kind {
	case "condition":
		next, step.Message = n.branch(cert, time.Now().UTC())
	case "wait":
		if step.Until == nil {
			until := time.Now().UTC().Add(time.Duration(n.Seconds) * time.Second)
			step.Until = &until
			step.State = "waiting"
			return r.saveWorkflowRun(ctx, &run)
		}
		if step.Until.After(time.Now()) {
			return nil
		}
	case "notify":
		if err = r.notifyWorkflow(ctx, &run, n, false); err != nil {
			return err
		}
		step.Message = "通知已入队"
	case "verify":
		view, e := DeploymentChecks(ctx, r.Store, n.TargetID)
		if e != nil {
			return e
		}
		if !view.Enabled || view.ReceiptStatus != "confirmed" || view.ReceiptID != run.receipt(v, n.TargetID) {
			return r.stopWorkflow(ctx, &run, v, "blocked", "未找到本次部署的已确认回执，禁止用其他代次替代")
		}
		changed := step.JobID != view.JobID || step.State != "waiting" || step.Message != view.Status
		step.JobID = view.JobID
		step.Message = view.Status
		switch view.Status {
		case "passed":
			step.Message = "线上核验通过"
		case "waiting", "queued", "propagating":
			if !changed {
				return nil
			}
			step.State = "waiting"
			return r.saveWorkflowRun(ctx, &run)
		default:
			return r.stopWorkflow(ctx, &run, v, "failed", "线上核验未通过，可仅重查此目标")
		}
	case "issue", "renew", "deploy":
		done, e := r.workflowWriter(ctx, &run, v, n, step, p, cert)
		if e != nil || !done {
			return e
		}
	default:
		return store.ErrConflict
	}
	step.State = "succeeded"
	run.Current = next
	if next == 0 {
		run.State = "succeeded"
	}
	return r.saveWorkflowRun(ctx, &run)
}

func (run *WorkflowRun) receipt(v WorkflowVersion, target string) string {
	for _, n := range v.Definition.Nodes {
		if n.Kind == "deploy" && n.TargetID == target {
			if step := run.step(n.ID); step != nil && step.State == "succeeded" {
				return step.JobID
			}
		}
	}
	return ""
}

func (r *Runner) workflowWriter(ctx context.Context, run *WorkflowRun, v WorkflowVersion, n WorkflowNode, step *WorkflowStep, p store.Principal, cert CertificateData) (bool, error) {
	if step.JobID == "" {
		if n.Kind == "issue" && cert.Status == "issued" || n.Kind == "renew" && cert.Fingerprint == "" || n.Kind == "deploy" && (cert.Status != "issued" || cert.Fingerprint == "") {
			return false, r.stopWorkflow(ctx, run, v, "blocked", "当前证书状态不允许此操作")
		}
		id, err := store.ID()
		if err != nil {
			return false, err
		}
		step.JobID = id
		step.State = "prepared"
		// Persist the exact ID before creating a child. A crash on either side of
		// CreateJob can only discover or create this one intent, never a second job.
		if err = r.saveWorkflowRun(ctx, run); err != nil {
			return false, err
		}
	}
	job, err := r.Store.Job(ctx, step.JobID)
	if errors.Is(err, sql.ErrNoRows) && step.State == "prepared" {
		job, err = r.enqueueWorkflowJob(ctx, run, v, n, step.JobID, p)
		if errors.Is(err, store.ErrResultUnknown) {
			return false, r.stopWorkflow(ctx, run, v, "blocked", "资源存在其他尚未核对的任务")
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, r.stopWorkflow(ctx, run, v, "blocked", "缺少原子任务记录，不能重放")
	}
	if err != nil {
		return false, err
	}
	switch job.State {
	case "succeeded":
		if n.Kind != "deploy" {
			var result struct {
				Fingerprint string `json:"fingerprint"`
			}
			if json.Unmarshal(job.Result, &result) != nil || result.Fingerprint == "" || cert.Status != "issued" || result.Fingerprint != cert.Fingerprint {
				return false, r.stopWorkflow(ctx, run, v, "blocked", "签发回执与证书代次不匹配")
			}
			run.fingerprint = cert.Fingerprint
		}
		step.Message = "子任务已确认"
		return true, nil
	case "queued", "running", "retry":
		if step.State == "waiting" {
			return false, nil
		}
		step.State = "waiting"
		return false, r.saveWorkflowRun(ctx, run)
	case "unknown", "partial":
		return false, r.stopWorkflow(ctx, run, v, "paused", "结果未确认，请先在任务中心核对原任务")
	default:
		return false, r.stopWorkflow(ctx, run, v, "failed", "子任务未完成，核对后可从此节点重试")
	}
}

func (r *Runner) enqueueWorkflowJob(ctx context.Context, run *WorkflowRun, v WorkflowVersion, n WorkflowNode, id string, p store.Principal) (store.Job, error) {
	resource, kind, action, version := run.CertificateID, "certificates", "execute", v.Definition.CertificateVersion
	attempts := 3
	if n.Kind == "renew" {
		action = "renew"
	}
	if n.Kind == "deploy" {
		resource, kind, action, version = n.TargetID, "deployments", "deploy", n.TargetVersion
		target, err := r.Store.Object(ctx, resource)
		if err != nil {
			return store.Job{}, err
		}
		var d DeploymentData
		if err = json.Unmarshal(target.Data, &d); err != nil {
			return store.Job{}, err
		}
		if deploymentSubmissionPending(d.Info) {
			return store.Job{}, store.ErrResultUnknown
		}
		policy, err := NormalizeDeploymentRetryPolicy(d.RetryPolicy)
		if err != nil {
			return store.Job{}, err
		}
		attempts = policy.MaxAttempts
	}
	payload, err := json.Marshal(workflowPayload{run.ID, n.ID, action, version})
	if err != nil {
		return store.Job{}, err
	}
	key := fmt.Sprintf("workflow:%s:%d:%d", run.ID, n.ID, len(run.Steps))
	return r.Store.CreateJob(ctx, store.Job{ID: id, OwnerID: p.User.ID, Kind: kind, ResourceID: resource, Submission: store.Submission(p), Payload: payload, OccurrenceKey: key, MaxAttempts: attempts})
}

// ControlWorkflow pauses at checkpoints, resumes or requests cancellation of
// the current child. Cancelling never unwinds a previously confirmed deployment.
func (r *Runner) ControlWorkflow(ctx context.Context, p store.Principal, id string, revision int64, action string) (WorkflowRun, error) {
	if !p.Admin() || p.Token {
		return WorkflowRun{}, store.ErrForbidden
	}
	run, err := r.workflowRun(ctx, id)
	if err != nil {
		return run, err
	}
	release, err := r.Store.LockResources(ctx, []string{"workflow:" + run.CertificateID})
	if err != nil {
		return run, err
	}
	defer release()
	run, err = r.workflowRun(ctx, id)
	if err != nil {
		return run, err
	}
	if run.Revision != revision || !run.finishable() {
		return run, store.ErrConflict
	}
	step := run.step(run.Current)
	switch action {
	case "pause":
		if run.State != "running" {
			return run, store.ErrConflict
		}
		// Never revoke a live writer's authorization mid-request. Receipt-based
		// read-only observations can continue independently while the run waits.
		if step != nil && step.JobID != "" && step.Kind != "verify" {
			child, e := r.Store.Job(ctx, step.JobID)
			if e != nil {
				return run, e
			}
			if child.State == "queued" || child.State == "running" || child.State == "retry" {
				return run, store.ErrResourceBusy
			}
		}
		run.State = "held"
	case "cancel":
		if step != nil && step.JobID != "" && step.Kind != "verify" {
			if err = r.Store.CancelJob(ctx, step.JobID); err != nil {
				return run, err
			}
		}
		run.State = "cancelled"
	case "resume":
		if run.State != "held" && ((run.State != "failed" && run.State != "paused") || step == nil) {
			return run, store.ErrConflict
		}
		if _, err = r.workflowPrincipal(ctx, run.ownerID); err != nil {
			return run, err
		}
		v, e := r.workflowVersion(ctx, run.WorkflowID)
		if e != nil {
			return run, e
		}
		if v.State != "published" || v.Version != run.Version {
			return run, store.ErrConflict
		}
		cert, e := r.validateWorkflow(ctx, v)
		if e != nil {
			return run, e
		}
		if run.State == "held" {
			run.State = "running"
			break
		}
		n := v.Definition.node(run.Current)
		if n.Kind == "verify" {
			view, e := DeploymentChecks(ctx, r.Store, n.TargetID)
			if e != nil {
				return run, e
			}
			if !view.Enabled || view.ReceiptStatus != "confirmed" || view.ReceiptID != run.receipt(v, n.TargetID) || cert.Fingerprint != run.fingerprint {
				return run, store.ErrConflict
			}
			switch view.Status {
			case "passed", "waiting", "queued", "propagating":
			default:
				if _, e = RecheckDeployment(ctx, r.Store, p, n.TargetID, view.Version, view.ReceiptID); e != nil {
					return run, e
				}
			}
		} else {
			j, e := r.Store.Job(ctx, step.JobID)
			if e != nil {
				return run, e
			}
			switch j.State {
			case "succeeded":
				step.State = "waiting"
			case "failed", "cancelled":
				if j.HasDeploymentSubmission() || run.State == "paused" && j.Kind == "deployments" && j.ErrorCode != "confirmed_no_write" {
					return run, store.ErrResultUnknown
				}
				if cert.Fingerprint != run.fingerprint {
					return run, store.ErrConflict
				}
				return r.retryWorkflowChild(ctx, run, n, j)
			case "unknown", "partial":
				return run, store.ErrResultUnknown
			default:
				return run, store.ErrResourceBusy
			}
		}
		run.State = "running"
	default:
		return run, store.ErrConflict
	}
	if err = r.saveWorkflowRun(ctx, &run); err != nil {
		return run, err
	}
	return run, nil
}

// Reactivate the original child and parent atomically. This keeps CA order
// checkpoints and the original submitter even after a failed issuance.
func (r *Runner) retryWorkflowChild(ctx context.Context, run WorkflowRun, n WorkflowNode, j store.Job) (WorkflowRun, error) {
	release, err := r.Store.LockResources(ctx, []string{"object:" + j.ResourceID, "job:" + j.ID, "job-submit:" + j.ResourceID})
	if err != nil {
		return run, err
	}
	defer release()
	if err = r.Store.CheckJobSubmission(ctx, j.ResourceID); err != nil {
		return run, err
	}
	var payload workflowPayload
	if json.Unmarshal(j.Payload, &payload) != nil || payload.RunID != run.ID || payload.NodeID != n.ID || run.ownerID != j.OwnerID {
		return run, store.ErrConflict
	}
	tx, err := r.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return run, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, "UPDATE jobs SET state='queued',attempt=0,cancel_requested=FALSE,error_code='',error_message='',result_ciphertext=NULL,next_run_at=UTC_TIMESTAMP(6),lease_owner=NULL,lease_until=NULL,updated_at=UTC_TIMESTAMP(6) WHERE id=? AND state=? AND fencing_token=?", j.ID, j.State, j.FencingToken)
	if err != nil {
		return run, err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return run, store.ErrConflict
	}
	run.State = "running"
	attempt := run.appendStep(n)
	attempt.State = "waiting"
	attempt.JobID = j.ID
	if err = writeWorkflowRun(ctx, tx, &run); err != nil {
		return run, err
	}
	return run, tx.Commit()
}

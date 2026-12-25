package automation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func (r *Runner) workflowVersions(ctx context.Context, filter string, args ...any) ([]WorkflowVersion, error) {
	rows, err := r.Store.DB.QueryContext(ctx, `SELECT id,certificate_id,version,revision,state,automatic,owner_id,definition,bindings,created_at FROM certificate_workflows`+filter, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []WorkflowVersion{}
	for rows.Next() {
		var v WorkflowVersion
		var d, b []byte
		if err = rows.Scan(&v.ID, &v.CertificateID, &v.Version, &v.Revision, &v.State, &v.Automatic, &v.ownerID, &d, &b, &v.CreatedAt); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(d, &v.Definition); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(b, &v.bindings); err != nil {
			return nil, err
		}
		if v.CertificateID != v.Definition.CertificateID {
			return nil, store.ErrConflict
		}
		list = append(list, v)
	}
	return list, rows.Err()
}
func (r *Runner) workflowVersion(ctx context.Context, id string) (WorkflowVersion, error) {
	versions, err := r.workflowVersions(ctx, " WHERE id=?", id)
	if err != nil {
		return WorkflowVersion{}, err
	}
	if len(versions) == 0 {
		return WorkflowVersion{}, sql.ErrNoRows
	}
	return versions[0], nil
}

type workflowCheckpoint struct {
	Current     int            `json:"current"`
	Steps       []WorkflowStep `json:"steps"`
	Fingerprint string         `json:"fingerprint"`
}

func (run WorkflowRun) checkpoint() (string, error) {
	raw, err := json.Marshal(workflowCheckpoint{run.Current, run.Steps, run.fingerprint})
	return string(raw), err
}
func (r *Runner) workflowRuns(ctx context.Context, filter string, args ...any) ([]WorkflowRun, error) {
	rows, err := r.Store.DB.QueryContext(ctx, `SELECT id,workflow_id,certificate_id,version,revision,state,owner_id,checkpoint_data,created_at,updated_at FROM certificate_workflow_runs`+filter, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []WorkflowRun{}
	for rows.Next() {
		var run WorkflowRun
		var raw []byte
		var cp workflowCheckpoint
		if err = rows.Scan(&run.ID, &run.WorkflowID, &run.CertificateID, &run.Version, &run.Revision, &run.State, &run.ownerID, &raw, &run.CreatedAt, &run.UpdatedAt); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &cp); err != nil {
			return nil, err
		}
		run.Current, run.Steps, run.fingerprint = cp.Current, cp.Steps, cp.Fingerprint
		list = append(list, run)
	}
	return list, rows.Err()
}
func (r *Runner) workflowRun(ctx context.Context, id string) (WorkflowRun, error) {
	runs, err := r.workflowRuns(ctx, " WHERE id=?", id)
	if err != nil {
		return WorkflowRun{}, err
	}
	if len(runs) == 0 {
		return WorkflowRun{}, sql.ErrNoRows
	}
	return runs[0], nil
}

// Workflows returns selector metadata alongside definitions and their history.
func (r *Runner) Workflows(ctx context.Context) (WorkflowCatalog, error) {
	out := WorkflowCatalog{Resources: []WorkflowResource{}}
	var err error
	out.Versions, err = r.workflowVersions(ctx, " ORDER BY created_at DESC,version DESC")
	if err != nil {
		return out, err
	}
	out.Runs, err = r.workflowRuns(ctx, " ORDER BY created_at DESC,id DESC")
	if err != nil {
		return out, err
	}
	for _, kind := range []string{"certificates", "deployments", "notification_channels"} {
		objects, e := r.Store.Objects(ctx, kind)
		if e != nil {
			return out, e
		}
		for _, o := range objects {
			if !o.Active {
				continue
			}
			resource := WorkflowResource{ID: o.ID, Name: o.Name, Kind: o.Kind, Version: o.ConfigVersion}
			if kind == "deployments" {
				var d DeploymentData
				if e = json.Unmarshal(o.Data, &d); e != nil {
					return out, e
				}
				resource.CertificateID = d.CertificateID
			}
			out.Resources = append(out.Resources, resource)
		}
	}
	return out, nil
}

// CreateWorkflow saves a new draft without modifying published or historical rows.
func (r *Runner) CreateWorkflow(ctx context.Context, p store.Principal, d WorkflowDefinition) (WorkflowVersion, error) {
	var v WorkflowVersion
	if !p.Admin() || p.Token {
		return v, store.ErrForbidden
	}
	if err := d.validateGraph(); err != nil {
		return v, err
	}
	release, err := r.Store.LockResources(ctx, []string{"workflow:" + d.CertificateID, "resource-catalog"})
	if err != nil {
		return v, err
	}
	defer release()
	_, bindings, err := r.workflowBindings(ctx, d)
	if err != nil {
		return v, err
	}
	id, err := store.ID()
	if err != nil {
		return v, err
	}
	var number int64
	if err = r.Store.DB.QueryRowContext(ctx, "SELECT COALESCE(MAX(version),0)+1 FROM certificate_workflows WHERE certificate_id=?", d.CertificateID).Scan(&number); err != nil {
		return v, err
	}
	definition, err := json.Marshal(d)
	if err != nil {
		return v, err
	}
	refs, err := json.Marshal(bindings)
	if err != nil {
		return v, err
	}
	_, err = r.Store.DB.ExecContext(ctx, `INSERT INTO certificate_workflows(id,certificate_id,version,revision,state,automatic,owner_id,definition,bindings,created_at) VALUES(?,?,?,1,'draft',FALSE,?,?,?,UTC_TIMESTAMP(6))`, id, d.CertificateID, number, p.User.ID, string(definition), string(refs))
	if err != nil {
		return v, err
	}
	return r.workflowVersion(ctx, id)
}

// Take the same locks used by the legacy scheduler, including deployments which
// are not nodes in the new graph. Lock the catalog while discovering membership.
func (r *Runner) lockWorkflowSchedule(ctx context.Context, certificateID string) (func(), error) {
	catalog, err := r.Store.LockResources(ctx, []string{"resource-catalog"})
	if err != nil {
		return nil, err
	}
	deployments, err := r.Store.Objects(ctx, "deployments")
	if err != nil {
		catalog()
		return nil, err
	}
	ids := []string{certificateID}
	keys := []string{"workflow:" + certificateID, "object:" + certificateID}
	for _, o := range deployments {
		var d DeploymentData
		if e := json.Unmarshal(o.Data, &d); e != nil {
			catalog()
			return nil, e
		}
		if d.CertificateID == certificateID {
			ids = append(ids, o.ID)
			keys = append(keys, "object:"+o.ID)
		}
	}
	unlock, err := r.Store.LockResources(ctx, keys)
	if err != nil {
		catalog()
		return nil, err
	}
	release := func() { unlock(); catalog() }
	for _, id := range ids {
		if err = r.Store.CheckJobSubmission(ctx, id); err != nil {
			release()
			return nil, err
		}
	}
	return release, nil
}

// PublishWorkflow atomically switches the scheduling source, including rollback
// to an archived definition. The original certificate and target IDs never change.
func (r *Runner) PublishWorkflow(ctx context.Context, p store.Principal, id string, req WorkflowPublishRequest, disable bool) (WorkflowVersion, error) {
	if !p.Admin() || p.Token {
		return WorkflowVersion{}, store.ErrForbidden
	}
	v, err := r.workflowVersion(ctx, id)
	if err != nil {
		return v, err
	}
	release, err := r.lockWorkflowSchedule(ctx, v.CertificateID)
	if err != nil {
		return v, err
	}
	defer release()
	v, err = r.workflowVersion(ctx, id)
	if err != nil {
		return v, err
	}
	if v.Revision != req.Revision || disable && v.State == "disabled" {
		return v, store.ErrConflict
	}
	active, err := r.workflowRuns(ctx, " WHERE active_certificate=?", v.CertificateID)
	if err != nil {
		return v, err
	}
	if len(active) > 0 {
		return v, store.ErrResourceBusy
	}
	if !disable {
		if _, err = r.validateWorkflow(ctx, v); err != nil {
			return v, err
		}
		if req.Automatic && v.Definition.Nodes[0].Kind != "condition" {
			return v, WorkflowError("自动接管需要以证书临期条件作为入口")
		}
	}
	tx, err := r.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return v, err
	}
	defer tx.Rollback()
	state := "disabled"
	var published any
	if !disable {
		state = "published"
		published = v.CertificateID
		_, err = tx.ExecContext(ctx, `UPDATE certificate_workflows SET state='disabled',published_certificate=NULL,automatic=FALSE,revision=revision+1 WHERE published_certificate=? AND id<>?`, v.CertificateID, id)
		if err != nil {
			return v, err
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE certificate_workflows SET state=?,published_certificate=?,automatic=?,revision=revision+1,owner_id=? WHERE id=? AND revision=?`, state, published, !disable && req.Automatic, p.User.ID, id, req.Revision)
	if err != nil {
		return v, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return v, store.ErrConflict
	}
	if err = tx.Commit(); err != nil {
		return v, err
	}
	return r.workflowVersion(ctx, id)
}

func (r *Runner) saveWorkflowRun(ctx context.Context, run *WorkflowRun) error {
	return writeWorkflowRun(ctx, r.Store.DB, run)
}

func writeWorkflowRun(ctx context.Context, exec interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, run *WorkflowRun) error {
	raw, err := run.checkpoint()
	if err != nil {
		return err
	}
	var active any = run.CertificateID
	if run.State == "succeeded" || run.State == "cancelled" {
		active = nil
	}
	result, err := exec.ExecContext(ctx, `UPDATE certificate_workflow_runs SET state=?,active_certificate=?,checkpoint_data=?,updated_at=UTC_TIMESTAMP(6),revision=revision+1 WHERE id=? AND revision=?`, run.State, active, raw, run.ID, run.Revision)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return store.ErrConflict
	}
	run.Revision++
	run.UpdatedAt = time.Now().UTC()
	return nil
}

func workflowOccurrence(v WorkflowVersion, c CertificateData) string {
	return fmt.Sprintf("due:%s:%x", v.CertificateID, sha256.Sum256([]byte(c.Fingerprint+":"+c.NotAfter.UTC().Format(time.RFC3339Nano))))
}

func (r *Runner) workflowPrincipal(ctx context.Context, id string) (store.Principal, error) {
	u, err := r.Store.User(ctx, id)
	if err != nil {
		return store.Principal{}, err
	}
	p := store.Principal{User: u}
	if !u.Enabled || !p.Admin() {
		return p, store.ErrForbidden
	}
	return p, nil
}

// StartWorkflow starts a published version exactly once for a manual request ID.
func (r *Runner) StartWorkflow(ctx context.Context, p store.Principal, id string, req WorkflowRunRequest) (WorkflowRun, error) {
	if !p.Admin() || p.Token {
		return WorkflowRun{}, store.ErrForbidden
	}
	if !workflowRequestID.MatchString(req.RequestID) {
		return WorkflowRun{}, WorkflowError("请提供 8 到 64 位的请求编号")
	}
	v, err := r.workflowVersion(ctx, id)
	if err != nil {
		return WorkflowRun{}, err
	}
	key := "manual:" + v.ID + ":" + p.User.ID + ":" + req.RequestID
	prior, err := r.workflowRuns(ctx, " WHERE occurrence_key=?", key)
	if err != nil {
		return WorkflowRun{}, err
	}
	if len(prior) > 0 {
		return prior[0], nil
	}
	return r.startWorkflow(ctx, v, p.User.ID, req.Revision, key)
}

func (r *Runner) startWorkflow(ctx context.Context, v WorkflowVersion, owner string, revision int64, key string) (WorkflowRun, error) {
	var run WorkflowRun
	release, err := r.lockWorkflowSchedule(ctx, v.CertificateID)
	if err != nil {
		return run, err
	}
	defer release()
	v, err = r.workflowVersion(ctx, v.ID)
	if err != nil {
		return run, err
	}
	if v.State != "published" || v.Revision != revision {
		return run, store.ErrConflict
	}
	var cert CertificateData
	if key == "" {
		// Record a due occurrence even if its owner or bindings have changed.
		// The first tick will block it before any child or notification is sent,
		// leaving an actionable history entry instead of a silent renewal gap.
		o, e := r.workflowObject(ctx, v.CertificateID, "certificates", 0)
		if e != nil {
			return run, e
		}
		if e = json.Unmarshal(o.Data, &cert); e != nil {
			return run, e
		}
		if !v.Automatic || v.ownerID != owner || !workflowDue(v, cert) {
			return run, store.ErrConflict
		}
		key = workflowOccurrence(v, cert)
	} else {
		if _, err = r.workflowPrincipal(ctx, owner); err != nil {
			return run, err
		}
		if cert, err = r.validateWorkflow(ctx, v); err != nil {
			return run, err
		}
	}
	prior, err := r.workflowRuns(ctx, " WHERE occurrence_key=?", key)
	if err != nil {
		return run, err
	}
	if len(prior) > 0 {
		return prior[0], nil
	}
	id, err := store.ID()
	if err != nil {
		return run, err
	}
	run = WorkflowRun{ID: id, WorkflowID: v.ID, Version: v.Version, CertificateID: v.CertificateID, Current: v.Definition.Nodes[0].ID, Steps: []WorkflowStep{}, State: "running", Revision: 1, ownerID: owner, fingerprint: cert.Fingerprint}
	raw, err := run.checkpoint()
	if err != nil {
		return run, err
	}
	_, err = r.Store.DB.ExecContext(ctx, `INSERT INTO certificate_workflow_runs(id,workflow_id,certificate_id,version,revision,state,active_certificate,occurrence_key,owner_id,checkpoint_data,created_at,updated_at) VALUES(?,?,?,?,1,'running',?,?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, id, v.ID, v.CertificateID, v.Version, v.CertificateID, key, owner, raw)
	if store.IsDuplicate(err) {
		return run, store.ErrResourceBusy
	}
	if err != nil {
		return run, err
	}
	return r.workflowRun(ctx, id)
}

func workflowDue(v WorkflowVersion, c CertificateData) bool {
	if len(v.Definition.Nodes) == 0 || v.Definition.Nodes[0].Kind != "condition" || c.NotAfter.IsZero() {
		return false
	}
	return !c.NotAfter.After(time.Now().UTC().Add(time.Duration(v.Definition.Nodes[0].Days) * 24 * time.Hour))
}

func (r *Runner) workflowOwnsSchedule(ctx context.Context, o store.Object) (bool, error) {
	if o.Kind != "certificates" && o.Kind != "deployments" {
		return false, nil
	}
	id := o.ID
	if o.Kind == "deployments" {
		var d DeploymentData
		if err := json.Unmarshal(o.Data, &d); err != nil {
			return false, err
		}
		id = d.CertificateID
	}
	var owned bool
	err := r.Store.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM certificate_workflows WHERE published_certificate=? AND automatic=TRUE) OR EXISTS(SELECT 1 FROM certificate_workflow_runs WHERE active_certificate=?)`, id, id).Scan(&owned)
	return owned, err
}

func (r *Runner) scheduleWorkflows(ctx context.Context) error {
	versions, err := r.workflowVersions(ctx, " WHERE automatic=TRUE AND state='published'")
	if err != nil {
		return err
	}
	var failures []error
	for _, v := range versions {
		o, e := r.Store.Object(ctx, v.CertificateID)
		if e != nil || !o.Active {
			continue
		}
		var c CertificateData
		if json.Unmarshal(o.Data, &c) != nil || !workflowDue(v, c) {
			continue
		}
		var exists bool
		if e = r.Store.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM certificate_workflow_runs WHERE active_certificate=? OR occurrence_key=?)`, v.CertificateID, workflowOccurrence(v, c)).Scan(&exists); e != nil {
			return e
		}
		if exists {
			continue
		}
		if _, e = r.startWorkflow(ctx, v, v.ownerID, v.Revision, ""); e != nil && !errors.Is(e, store.ErrResourceBusy) {
			failures = append(failures, e)
		}
	}
	runs, err := r.workflowRuns(ctx, " WHERE state='running' ORDER BY updated_at,id")
	if err != nil {
		return err
	}
	for _, run := range runs {
		if err = ctx.Err(); err != nil {
			return err
		}
		if e := r.advanceWorkflow(ctx, run); e != nil && !errors.Is(e, store.ErrResourceBusy) {
			failures = append(failures, e)
		}
	}
	return errors.Join(failures...)
}

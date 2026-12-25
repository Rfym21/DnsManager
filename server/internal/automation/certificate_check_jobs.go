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

const checkJobKind = "certificate_check"

func init() {
	registerSchedule((*Runner).scheduleCertificateChecks)
	registerJobCheck(checkJobKind, (*Runner).authorizeCertificateCheck)
	registerJobHandler(checkJobKind, func(r *Runner, ctx context.Context, j store.Job) (any, error) {
		return r.observeCertificate(ctx, j, tlsObserver{})
	})
}

// Re-evaluate both the original grant and the current token scope before a
// dial and again before accepting the result, even after a queue delay.
func (r *Runner) authorizeCertificateCheck(ctx context.Context, j store.Job, p store.Principal) error {
	if j.Submission == nil || !p.Admin() || !p.AllowsScope("admin") {
		return store.ErrForbidden
	}
	if !p.Token {
		return nil
	}
	var raw []byte
	err := r.Store.DB.QueryRowContext(ctx, "SELECT scopes FROM api_tokens WHERE token_hash=? AND user_id=? AND expires_at>UTC_TIMESTAMP(6)", p.TokenHash, p.User.ID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrForbidden
	}
	if err != nil {
		return err
	}
	if json.Unmarshal(raw, &p.Scopes) != nil || !p.AllowsScope("admin") {
		return store.ErrForbidden
	}
	return nil
}

// RecheckDeployment submits a read-only observation of the selected receipt.
// No addresses, provider operations or deployment settings come from the caller.
func RecheckDeployment(ctx context.Context, s *store.Store, p store.Principal, deploymentID string, version int64, receiptID string) (store.Job, error) {
	if !p.Admin() || !p.AllowsScope("admin") {
		return store.Job{}, store.ErrForbidden
	}
	unlock, err := s.LockResources(ctx, []string{"object:" + deploymentID})
	if err != nil {
		return store.Job{}, err
	}
	defer unlock()
	st, err := deploymentCheck(ctx, s, deploymentID)
	if err != nil {
		return store.Job{}, err
	}
	if !st.mayProbe() || version != st.Version || receiptID == "" || receiptID != st.data.ReceiptID {
		return store.Job{}, store.ErrConflict
	}
	if st.jobState == "retry" {
		// An explicit recheck can bring the scheduled observation forward. It does
		// not reset propagation grace or replace the original job's authority.
		res, e := s.DB.ExecContext(ctx, "UPDATE jobs SET next_run_at=UTC_TIMESTAMP(6) WHERE id=? AND kind=? AND state='retry' AND cancel_requested=FALSE", st.check.JobID, checkJobKind)
		if e != nil {
			return store.Job{}, e
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return store.Job{}, store.ErrConflict
		}
		return s.Job(ctx, st.check.JobID)
	}
	if st.jobState == "queued" || st.jobState == "running" {
		return s.Job(ctx, st.check.JobID)
	}
	return enqueueCertificateCheck(ctx, s, st, p)
}

type checkJobPayload struct {
	DeploymentID  string `json:"deployment_id"`
	ReceiptID     string `json:"receipt_id"`
	PolicyVersion int64  `json:"policy_version"`
}

// The deployment lock serializes reservations, never the external TLS dial.
func enqueueCertificateCheck(ctx context.Context, s *store.Store, st deploymentCheckState, p store.Principal) (store.Job, error) {
	var job store.Job
	check := st.check
	if !st.mayProbe() || check.ReceiptAt == nil || check.ExpectedFingerprint == "" {
		return job, store.ErrConflict
	}
	if err := check.Policy.normalize(st.domains); err != nil {
		return job, err
	}
	var err error
	first := check.CheckID == ""
	if first {
		check.CheckID, err = store.ID()
		if err != nil {
			return job, err
		}
		until := check.ReceiptAt.Add(time.Duration(check.Policy.GraceMinutes) * time.Minute)
		check.GraceUntil = &until
	}
	check.JobID, err = store.ID()
	if err != nil {
		return job, err
	}
	check.Status = "queued"
	check.NextRunAt = nil
	id := st.deployment.ID
	payload, _ := json.Marshal(checkJobPayload{id, check.ReceiptID, st.Version})
	job = store.Job{ID: check.JobID, ResourceID: check.CheckID, Kind: checkJobKind, OwnerID: p.User.ID, Submission: store.Submission(p), Payload: payload}
	enc, err := s.Encrypt("certificate-check:"+check.CheckID, check)
	if err != nil {
		return job, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return job, err
	}
	defer tx.Rollback()
	if first {
		_, err = tx.ExecContext(ctx, "INSERT INTO certificate_checks(id,deployment_id,receipt_id,policy_version,job_id,data_ciphertext,created_at) VALUES(?,?,?,?,?,?,UTC_TIMESTAMP(6))", check.CheckID, id, check.ReceiptID, st.Version, job.ID, enc)
	} else {
		_, err = tx.ExecContext(ctx, "UPDATE certificate_checks SET job_id=?,data_ciphertext=? WHERE id=?", job.ID, enc, check.CheckID)
	}
	if err != nil {
		return job, err
	}
	if err = s.InsertJobTx(ctx, tx, job); err != nil {
		return job, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE certificate_check_policies SET seen_version=? WHERE deployment_id=? AND version=?", st.deployment.Version, id, st.Version); err != nil {
		return job, err
	}
	if err = tx.Commit(); err != nil {
		return job, err
	}
	return s.Job(ctx, job.ID)
}

// Only deployments changed since a policy was saved or scanned are candidates.
// This survives crashes after a confirmed deployment or manual reconciliation.
func (r *Runner) scheduleCertificateChecks(ctx context.Context) error {
	rows, err := r.Store.DB.QueryContext(ctx, `SELECT p.deployment_id FROM certificate_check_policies p JOIN objects o ON o.id=p.deployment_id
 WHERE p.enabled=TRUE AND o.version<>p.seen_version ORDER BY o.updated_at,p.deployment_id LIMIT 48`)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	var failures []error
	for _, id := range ids {
		if e := r.scheduleDeploymentCheck(ctx, id); e != nil && !errors.Is(e, store.ErrResourceBusy) && !errors.Is(e, sql.ErrNoRows) {
			failures = append(failures, e)
		}
	}
	return errors.Join(failures...)
}

func (r *Runner) scheduleDeploymentCheck(ctx context.Context, id string) error {
	unlock, err := r.Store.LockResources(ctx, []string{"object:" + id})
	if err != nil {
		return err
	}
	defer unlock()
	st, err := deploymentCheck(ctx, r.Store, id)
	if err != nil {
		return err
	}
	if st.mayProbe() && st.receiptStatus == "confirmed" && st.data.ReceiptID != st.ExcludeReceipt && st.check.CheckID == "" && st.Submission != nil {
		submission := store.Job{Kind: checkJobKind, OwnerID: st.OwnerID, Submission: st.Submission}
		p, e := r.principal(ctx, submission)
		if e == nil {
			e = r.authorizeCertificateCheck(ctx, submission, p)
		}
		if e != nil && !errors.Is(e, store.ErrForbidden) && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if e == nil {
			if _, e = enqueueCertificateCheck(ctx, r.Store, st, p); !errors.Is(e, ErrCheckPolicy) {
				return e
			}
		}
	}
	_, err = r.Store.DB.ExecContext(ctx, "UPDATE certificate_check_policies SET seen_version=? WHERE deployment_id=? AND version=?", st.deployment.Version, id, st.Version)
	return err
}

func (st deploymentCheckState) matches(job store.Job, payload checkJobPayload) bool {
	return st.mayProbe() && st.check.JobID == job.ID && st.check.CheckID == job.ResourceID && st.Version == payload.PolicyVersion && st.data.ReceiptID == payload.ReceiptID && st.check.GraceUntil != nil
}

func (r *Runner) observeCertificate(ctx context.Context, job store.Job, observer tlsObserver) (any, error) {
	var payload checkJobPayload
	if job.Submission == nil || json.Unmarshal(job.Payload, &payload) != nil || job.Kind != checkJobKind {
		return nil, store.ErrForbidden
	}
	if err := r.check(ctx, job); err != nil {
		return nil, err
	}
	var lease int
	if err := r.Store.DB.QueryRowContext(ctx, "SELECT 1 FROM jobs WHERE id=? AND state='running' AND cancel_requested=FALSE AND lease_owner=? AND fencing_token=? AND lease_until>UTC_TIMESTAMP(6)", job.ID, job.LeaseOwner, job.FencingToken).Scan(&lease); err != nil {
		return nil, store.ErrLeaseLost
	}
	st, err := deploymentCheck(ctx, r.Store, payload.DeploymentID)
	if err != nil {
		return nil, err
	}
	stale := map[string]string{"status": "stale"}
	if !st.matches(job, payload) {
		return stale, nil
	}
	policy := st.check.Policy
	if err = policy.normalize(st.domains); err != nil {
		return nil, err
	}
	observations := observer.observe(ctx, policy, st.check.ExpectedFingerprint)
	if err = r.check(ctx, job); err != nil {
		return nil, err
	}
	// Renewals, account edits, policy edits and deployments can all invalidate
	// the observations while the connection is in flight. Re-read under locks.
	unlock, err := r.Store.LockResources(ctx, []string{"object:" + payload.DeploymentID, "object:" + st.data.CertificateID, "object:" + st.data.AccountID})
	if err != nil {
		return nil, &RetryError{Err: err, After: 5 * time.Second}
	}
	defer unlock()
	st, err = deploymentCheck(ctx, r.Store, payload.DeploymentID)
	if err != nil {
		return nil, err
	}
	if !st.matches(job, payload) {
		return stale, nil
	}
	check := st.check
	check.record(observations, time.Now().UTC())
	if err = r.saveCertificateCheck(ctx, job, payload.DeploymentID, &check); err != nil {
		return nil, err
	}
	result := map[string]string{"check_id": check.CheckID, "status": check.Status}
	if check.NextRunAt != nil {
		return result, &DeferredError{Err: errors.New("等待证书传播，已安排只读复查"), Until: *check.NextRunAt}
	}
	return result, nil
}

func (c *certificateCheck) record(endpoints []TLSEndpoint, now time.Time) {
	c.Endpoints = endpoints
	c.CheckedAt = &now
	c.NextRunAt = nil
	c.Status = "passed"
	if len(endpoints) == 0 {
		c.Status = "unreachable"
	}
	for _, ep := range endpoints {
		switch ep.Status {
		case "passed":
		case "mismatch":
			c.Status = "mismatch"
		case "wrong_host", "invalid_time", "untrusted_chain", "blocked", "too_many_addresses":
			if c.Status != "mismatch" {
				c.Status = "invalid"
			}
		default:
			if c.Status == "passed" {
				c.Status = "unreachable"
			}
		}
	}
	if c.Status == "passed" || !now.Before(*c.GraceUntil) {
		return
	}
	c.Status = "propagating"
	next := *c.GraceUntil
	for _, minute := range []int{1, 3, 10, 15} {
		at := c.ReceiptAt.Add(time.Duration(minute) * time.Minute)
		if at.After(now) && at.Before(next) {
			next = at
			break
		}
	}
	c.NextRunAt = &next
}

func (r *Runner) saveCertificateCheck(ctx context.Context, j store.Job, id string, c *certificateCheck) error {
	s := r.Store
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var cancelled bool
	err = tx.QueryRowContext(ctx, "SELECT cancel_requested FROM jobs WHERE id=? AND state='running' AND lease_owner=? AND fencing_token=? AND lease_until>UTC_TIMESTAMP(6) FOR UPDATE", j.ID, j.LeaseOwner, j.FencingToken).Scan(&cancelled)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrLeaseLost
	}
	if err != nil {
		return err
	}
	if cancelled {
		return store.ErrCancelled
	}
	// An alert belongs to this target. A successful replacement deployment
	// also closes it, even if a different receipt raised the alert.
	var policy savedCheckPolicy
	var cipher string
	err = tx.QueryRowContext(ctx, "SELECT policy_ciphertext FROM certificate_check_policies WHERE deployment_id=? AND enabled=TRUE AND version=? FOR UPDATE", id, c.Policy.Version).Scan(&cipher)
	if err != nil {
		return err
	}
	if err = s.Decrypt("certificate-check-policy:"+id, cipher, &policy); err != nil {
		return err
	}
	var event string
	switch {
	case c.Status != "passed" && c.Status != "propagating" && !c.Alerted:
		event = "failed"
		c.Alerted = true
	case c.Status == "passed" && policy.OpenAlert && !c.Recovered:
		event = "recovered"
		c.Recovered = true
	}
	if event != "" {
		policy.OpenAlert = event == "failed"
		cipher, err = s.Encrypt("certificate-check-policy:"+id, policy)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE certificate_check_policies SET policy_ciphertext=? WHERE deployment_id=? AND version=?", cipher, id, c.Policy.Version); err != nil {
			return err
		}
		title := "证书上线核验超出宽限期"
		if event == "recovered" {
			title = "证书上线核验已恢复"
		}
		msg := notifications.Message{Title: title, Event: "certificate_check." + event, ResourceID: id, Body: fmt.Sprintf("%s:%d · 请在证书核验页查看各端点结果。", c.Policy.Host, c.Policy.Port), Data: map[string]any{"check_id": c.CheckID, "receipt_id": c.ReceiptID, "status": c.Status}}
		if err = s.QueueBusinessEventTx(ctx, tx, "certificate-check:"+c.CheckID+":"+event, msg); err != nil {
			return err
		}
	}
	enc, err := s.Encrypt("certificate-check:"+c.CheckID, c)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE certificate_checks SET data_ciphertext=? WHERE id=? AND job_id=?
 AND EXISTS (SELECT 1 FROM certificate_check_policies WHERE deployment_id=? AND version=? AND enabled=TRUE)
 AND EXISTS (SELECT 1 FROM jobs WHERE id=? AND state='running' AND lease_owner=? AND fencing_token=? AND lease_until>UTC_TIMESTAMP(6) AND cancel_requested=FALSE)`, enc, c.CheckID, j.ID, id, c.Policy.Version, j.ID, j.LeaseOwner, j.FencingToken)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrLeaseLost
	}
	return tx.Commit()
}

// Suppress outbox retries if the deployment has moved on or probing was disabled.
func (r *Runner) checkNotificationCurrent(ctx context.Context, m notifications.Message) (bool, error) {
	if m.Event != "certificate_check.failed" && m.Event != "certificate_check.recovered" {
		return true, nil
	}
	st, err := deploymentCheck(ctx, r.Store, m.ResourceID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return st.mayProbe() && st.check.CheckID != "" && st.check.CheckID == m.Data["check_id"] && st.OpenAlert == (m.Event == "certificate_check.failed"), nil
}

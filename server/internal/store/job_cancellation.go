package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/dns-manager/dnsmgr/server/internal/database"
)

// CancelJob notifies a live executor or settles a job without a live lease.
func (s *Store) CancelJob(ctx context.Context, id string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var active bool
	err = tx.QueryRowContext(ctx, "SELECT state='running' AND lease_until>UTC_TIMESTAMP(6) FROM jobs WHERE id=? AND state IN ('queued','retry','running') FOR UPDATE", id).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE jobs SET cancel_requested=TRUE,updated_at=UTC_TIMESTAMP(6) WHERE id=?", id); err != nil {
		return err
	}
	if !active {
		if err = s.settleAbandonedCancellation(ctx, tx, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// HasDeploymentSubmission reports whether a checkpoint may represent an
// unconfirmed deployment. A damaged checkpoint cannot establish a safe replay.
func (j Job) HasDeploymentSubmission() bool {
	if j.Kind != "deployments" || len(j.Checkpoint) == 0 {
		return false
	}
	var checkpoint map[string]json.RawMessage
	if json.Unmarshal(j.Checkpoint, &checkpoint) != nil {
		return true
	}
	_, pending := checkpoint["_dnsmgr_submit"]
	return pending
}

// The job row is locked. Keep the durable intent available to reconciliation
// even if the executor was interrupted between an external write and its reply.
func cancellationOutcome(ctx context.Context, tx *database.Tx, j Job) (state, code, message string, err error) {
	var pending bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM job_items WHERE job_id=? AND state IN ('running','unknown'))
		OR EXISTS(SELECT 1 FROM dns_challenge_intents WHERE job_id=? AND state<>'cleaned')`, j.ID, j.ID).Scan(&pending)
	if err != nil {
		return "", "", "", err
	}
	if pending || j.HasDeploymentSubmission() || (j.Kind == "certificates" && len(j.Checkpoint) > 0) {
		return "unknown", "result_unknown", "取消时有未核对的外部操作，请核对后恢复", nil
	}
	return "cancelled", "cancelled", "任务已取消", nil
}

func (s *Store) settleAbandonedCancellation(ctx context.Context, tx *database.Tx, id string) error {
	j, err := s.scanJob(tx.QueryRowContext(ctx, "SELECT "+jobColumns+" FROM jobs WHERE id=? FOR UPDATE", id))
	if err != nil {
		return err
	}
	state, code, message, err := cancellationOutcome(ctx, tx, j)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE jobs SET state=?,error_code=?,error_message=?,lease_owner=NULL,lease_until=NULL,updated_at=UTC_TIMESTAMP(6)
		WHERE id=? AND cancel_requested=TRUE AND fencing_token=? AND (state IN ('queued','retry') OR
		(state='running' AND lease_owner=? AND lease_until<=UTC_TIMESTAMP(6)))`, state, code, message, j.ID, j.FencingToken, j.LeaseOwner)
	if err = leaseResult(res, err); err != nil {
		return err
	}
	return s.jobCompletionEvent(ctx, tx, j, state)
}

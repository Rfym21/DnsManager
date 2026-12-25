package automation

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestAuditContention(t *testing.T) {
	t.Setenv("TEST_DATABASE_DSN", "")
	ctx := context.Background()
	s := workerStore(t)
	u := workerUser(t, s)
	rid, _ := store.ID()
	calls := 0
	w := Worker{Store: s, Lease: time.Minute, Handlers: map[string]Handler{"schedules": func(ctx context.Context, j store.Job) (any, error) { calls++; return nil, nil }}}
	j, e := s.CreateJob(ctx, store.Job{OwnerID: u.ID, ResourceID: rid, Kind: "schedules", MaxAttempts: 3, Payload: []byte("{}")})
	if e != nil {
		t.Fatal(e)
	}
	free, e := s.LockResources(ctx, []string{"object:" + rid})
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if free != nil {
			free()
		}
	}()
	for i := 1; i <= 3; i++ {
		if _, e = s.DB.Exec("UPDATE jobs SET next_run_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 SECOND) WHERE id=?", j.ID); e != nil {
			t.Fatal(e)
		}
		claim, e := s.ClaimJob(ctx, "audit-busy", time.Minute)
		if e != nil || claim.ID != j.ID {
			t.Fatal(e)
		}
		w.execute(ctx, claim)
		current, e := s.Job(ctx, j.ID)
		if e != nil {
			t.Fatal(e)
		}
		t.Logf("lock collision %d: state=%s attempt=%d code=%s handler_calls=%d", i, current.State, current.Attempt, current.ErrorCode, calls)
		if current.State != "retry" || current.Attempt != 0 || current.ErrorCode != "resource_busy" || calls != 0 {
			t.Error("lock contention charged as an attempt")
		}
	}
	free()
	free = nil
	if _, e = s.DB.Exec("UPDATE jobs SET next_run_at=UTC_TIMESTAMP(6) WHERE id=?", j.ID); e != nil {
		t.Fatal(e)
	}
	claim, e := s.ClaimJob(ctx, "audit-free", time.Minute)
	if e != nil || claim.ID != j.ID || claim.Attempt != 1 {
		t.Fatalf("first execution after contention: attempt=%d err=%v", claim.Attempt, e)
	}
	w.execute(ctx, claim)
	current, e := s.Job(ctx, j.ID)
	if e != nil || current.State != "succeeded" || current.Attempt != 1 || calls != 1 {
		t.Fatalf("state=%s attempt=%d calls=%d err=%v", current.State, current.Attempt, calls, e)
	}
}

func TestAuditCancelThenExit(t *testing.T) {
	t.Setenv("TEST_DATABASE_DSN", "")
	ctx := context.Background()
	s := workerStore(t)
	u := workerUser(t, s)
	rid, _ := store.ID()
	req := store.Job{OwnerID: u.ID, ResourceID: rid, Kind: "schedules", Payload: []byte("{}")}
	j, e := s.CreateJob(ctx, req)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.ClaimJob(ctx, "old", time.Minute)
	if e != nil || c.ID != j.ID {
		t.Fatal(e)
	}
	parent, stop := context.WithCancel(ctx)
	defer stop()
	w := Worker{Store: s, Lease: time.Minute, Handlers: map[string]Handler{"schedules": func(_ context.Context, j store.Job) (any, error) {
		if e := s.CancelJob(ctx, j.ID); e != nil {
			t.Fatal(e)
		}
		stop()
		return nil, context.Canceled
	}}}
	w.execute(parent, c)
	if _, e = s.DB.Exec("UPDATE jobs SET lease_until=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 SECOND) WHERE id=?", j.ID); e != nil {
		t.Fatal(e)
	}
	if e = (&Runner{Store: s}).cleanup(ctx); e != nil {
		t.Fatal(e)
	}
	_, take := s.ClaimJob(ctx, "new", time.Minute)
	curr, e := s.Job(ctx, j.ID)
	if e != nil {
		t.Fatal(e)
	}
	_, newErr := s.CreateJob(ctx, req)
	t.Logf("state=%s flag=%v reclaim=%v new_job=%v", curr.State, curr.CancelRequested, take, newErr)
	if curr.State != "cancelled" || curr.LeaseOwner != "" || !curr.CancelRequested || !errors.Is(take, sql.ErrNoRows) || newErr != nil {
		t.Error("cancelled writer stranded after worker exit")
	}
}

// Exercise with every configured database as well as the local SQLite fallback.
func TestCancelledWriteEvidence(t *testing.T) {
	ctx := context.Background()
	s := workerStore(t)
	u := workerUser(t, s)
	for _, tc := range []struct{ kind, mode, want string }{
		{"schedules", "expired", "unknown"}, {"deployments", "expired", "unknown"}, {"certificates", "expired", "unknown"},
		{"schedules", "active", "unknown"}, {"schedules", "retry", "cancelled"}, {"schedules", "waiting", "cancelled"},
	} {
		t.Run(tc.kind+"-"+tc.mode, func(t *testing.T) {
			rid, err := store.ID()
			if err != nil {
				t.Fatal(err)
			}
			req := store.Job{OwnerID: u.ID, ResourceID: rid, Kind: tc.kind, Payload: []byte("{}")}
			job, err := s.CreateJob(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			claimed, err := s.ClaimJob(ctx, "original", time.Minute)
			if err != nil || claimed.ID != job.ID {
				t.Fatal("initial claim", err)
			}
			if tc.want == "unknown" {
				switch tc.kind {
				case "schedules":
					err = s.SaveJobItem(ctx, claimed, store.JobItem{Index: 0, State: "running", Detail: []byte("{}")})
				case "deployments":
					err = s.CheckpointJob(ctx, claimed, map[string]any{"_dnsmgr_submit": map[string]string{"job_id": job.ID, "fingerprint": "test"}})
				case "certificates":
					err = s.CheckpointJob(ctx, claimed, map[string]string{"stage": "pending"})
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.mode == "waiting" {
				if err = s.CompleteJob(ctx, claimed, "retry", nil, "window_wait", "", time.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			if err = s.CancelJob(ctx, job.ID); err != nil {
				t.Fatal(err)
			}
			if _, err = s.ClaimJob(ctx, "second", time.Minute); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("cancelled job claimed", err)
			}
			switch tc.mode {
			case "expired":
				if _, err = s.DB.Exec("UPDATE jobs SET lease_until=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 SECOND) WHERE id=?", job.ID); err != nil {
					t.Fatal(err)
				}
				if _, err = s.ClaimJob(ctx, "second", time.Minute); !errors.Is(err, sql.ErrNoRows) {
					t.Fatal("cancelled job claimed after expiry", err)
				}
			case "active":
				err = s.CompleteJob(ctx, claimed, "cancelled", nil, "cancelled", "", time.Time{})
			case "retry":
				err = s.CompleteJob(ctx, claimed, "retry", nil, "resource_busy", "", time.Now().Add(time.Hour))
			}
			if tc.mode != "expired" && tc.mode != "waiting" && err != nil {
				t.Fatal(err)
			}
			current, err := s.Job(ctx, job.ID)
			if err != nil || current.State != tc.want || current.LeaseOwner != "" || !current.CancelRequested {
				t.Fatalf("state=%s, lease=%q, cancelled=%v err=%v", current.State, current.LeaseOwner, current.CancelRequested, err)
			}
			if err = s.CompleteJob(ctx, claimed, "succeeded", nil, "", "", time.Time{}); !errors.Is(err, store.ErrLeaseLost) {
				t.Fatal("late completion", err)
			}
			if tc.want == "unknown" {
				if _, err = s.CreateJob(ctx, req); !errors.Is(err, store.ErrResultUnknown) {
					t.Fatal("unreconciled write allowed", err)
				}
				if tc.kind == "deployments" && !current.HasDeploymentSubmission() {
					t.Fatal("lost deployment marker")
				}
			}
		})
	}
}

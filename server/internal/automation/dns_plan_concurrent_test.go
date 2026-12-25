package automation

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

// A scheduled scan must not publish the intermediate state of a DNS write.
// An independent TLS recheck should finish even while the account is locked.
func TestDNSPlanConcurrentHistoryAndRecheck(t *testing.T) {
	f := newMigrationPair(t)
	ctx, s := f.ctx, f.s
	tls := setupCheckFixtureOnStore(t, s, 0)
	tls.deploy("original", time.Now().UTC())
	if got := tls.run(tls.pki.observer(t, tls.pki.current)); got.Status != "passed" {
		t.Fatal(got.Status)
	}
	v := f.compare()
	a := f.submit(v, f.request(v, "create", 2))
	claim := func(kind string) store.Job {
		t.Helper()
		j, err := s.ClaimJob(ctx, "concurrent-"+kind, time.Minute)
		if err != nil || j.Kind != kind {
			t.Fatal("claim", kind, j.Kind, err)
		}
		return j
	}
	apply := claim(applyKind)
	if a.JobID != apply.ID {
		t.Fatal("wrong plan job")
	}
	if err := EnsureHistoryPolicy(ctx, s, f.target, f.p.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec("UPDATE zone_history_policies SET enabled=TRUE,next_run_at=? WHERE domain_id=?", time.Now().UTC().Add(-time.Minute), f.target.ID); err != nil {
		t.Fatal(err)
	}
	if err := tls.runner.scheduleHistoryDomain(ctx, f.target.ID); err != nil {
		t.Fatal(err)
	}
	scan := claim(historyJob)
	recheck := tls.recheck()
	probe := tls.claim()
	if probe.ID != recheck.ID {
		t.Fatal("wrong TLS job")
	}
	observer := tls.pki.observer(t, tls.pki.current)
	f.worker.Handlers[checkJobKind] = func(ctx context.Context, j store.Job) (any, error) {
		return tls.runner.observeCertificate(ctx, j, observer)
	}
	entered, resume := make(chan struct{}), make(chan struct{})
	original := f.worker.Handlers[applyKind]
	f.worker.Handlers[applyKind] = func(ctx context.Context, j store.Job) (any, error) {
		close(entered)
		select {
		case <-resume:
			return original(ctx, j)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); f.worker.execute(ctx, apply) }()
	finish := sync.OnceFunc(func() { close(resume); <-done })
	defer finish()
	select {
	case <-entered:
	case <-done:
		t.Fatal("plan did not acquire account lock")
	case <-time.After(10 * time.Second):
		t.Fatal("plan start timeout")
	}
	var wg sync.WaitGroup
	for _, j := range []store.Job{scan, probe} {
		wg.Go(func() { f.worker.execute(ctx, j) })
	}
	wg.Wait()
	busy, err := s.Job(ctx, scan.ID)
	if err != nil || busy.State != "retry" || busy.ErrorCode != "resource_busy" {
		t.Fatal("history must wait", busy.State, busy.ErrorCode, err)
	}
	if checked := tls.view(); checked.Status != "passed" || checked.ReceiptID != "original" || checked.JobID != probe.ID {
		t.Fatal("unexpected check result", checked.Status, checked.ReceiptID, checked.JobID)
	}
	if latest, err := zoneplan.Latest(ctx, s, f.target.ID); err != nil || latest.ID != v.TargetSnapshotID {
		t.Fatal("premature history capture", err)
	}
	f.assertWrites(0, 0, 0)
	finish()
	if j, err := s.Job(ctx, a.JobID); err != nil || j.State != "succeeded" {
		t.Fatal("plan failed", j.State, j.ErrorCode, err)
	}
	if _, err := s.DB.Exec("UPDATE jobs SET next_run_at=? WHERE id=? AND state='retry'", time.Now().UTC().Add(-time.Minute), scan.ID); err != nil {
		t.Fatal(err)
	}
	f.execute(scan.ID, "succeeded")
	latest, err := zoneplan.Latest(ctx, s, f.target.ID)
	if err != nil || latest.ID == v.TargetSnapshotID || len(latest.Records) != 5 {
		t.Fatal("wrong final snapshot", len(latest.Records), err)
	}
	if before, err := zoneplan.Load(ctx, s, f.target.ID, v.TargetSnapshotID); err != nil || len(before.Records) != 3 {
		t.Fatal("lost before-image", err)
	}
	f.assertWrites(2, 0, 0)
}

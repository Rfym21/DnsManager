package automation

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan/dnsfixture"
)

func agePlan(t *testing.T, s *store.Store, id string) {
	t.Helper()
	old := time.Now().UTC().AddDate(-1, 0, 0)
	for _, change := range []struct {
		query string
		args  []any
	}{
		{"UPDATE dns_plans SET created_at=?,expires_at=? WHERE id=?", []any{old, old, id}},
		{"UPDATE jobs SET created_at=?,updated_at=? WHERE resource_id=?", []any{old, old, id}},
		{"UPDATE dns_plan_items SET updated_at=? WHERE plan_id=?", []any{old, id}},
		{"UPDATE business_events SET dispatched_at=? WHERE EXISTS (SELECT 1 FROM jobs WHERE resource_id=? AND event_key LIKE CONCAT('job:',jobs.id,':%'))", []any{old, id}},
	} {
		if _, err := s.DB.Exec(change.query, change.args...); err != nil {
			t.Fatal(err)
		}
	}
}

func assertPlanRetained(t *testing.T, s *store.Store, id string, jobs, items, refs int) {
	t.Helper()
	for query, want := range map[string]int{
		"SELECT COUNT(*) FROM dns_plans WHERE id=?":                                      min(1, jobs),
		"SELECT COUNT(*) FROM jobs WHERE resource_id=?":                                  jobs,
		"SELECT COUNT(*) FROM dns_plan_items WHERE plan_id=?":                            items,
		"SELECT COUNT(*) FROM zone_snapshot_refs WHERE ref_type='dns-plan' AND ref_id=?": refs,
	} {
		var n int
		if err := s.DB.QueryRow(query, id).Scan(&n); err != nil || n != want {
			t.Fatalf("%s: got %d want %d (%v)", query, n, want, err)
		}
	}
}

func TestDNSPlanRetentionRemovesTerminalPlanAndReferences(t *testing.T) {
	f := newMigrationPair(t)
	v := f.compare()
	r := &Runner{Store: f.s}
	if err := r.cleanup(f.ctx); err != nil {
		t.Fatal(err)
	}
	assertPlanRetained(t, f.s, v.ID, 1, 0, 2)
	// Another consumer still owns the observations even after the plan expires.
	for id, kind := range map[string]string{v.SourceSnapshotID: "history_base", v.TargetSnapshotID: "history_open"} {
		if err := zoneplan.Reference(f.ctx, f.s, id, kind, v.ID); err != nil {
			t.Fatal(err)
		}
	}
	agePlan(t, f.s, v.ID)
	if err := r.cleanup(f.ctx); err != nil {
		t.Fatal(err)
	}
	assertPlanRetained(t, f.s, v.ID, 0, 0, 0)
	for id, domain := range map[string]string{v.SourceSnapshotID: f.source.ID, v.TargetSnapshotID: f.target.ID} {
		var n int
		if err := f.s.DB.QueryRow("SELECT COUNT(*) FROM zone_snapshot_refs WHERE snapshot_id=? AND ref_id=?", id, v.ID).Scan(&n); err != nil || n != 1 {
			t.Fatal("lost shared reference", n, err)
		}
		if _, err := zoneplan.Load(f.ctx, f.s, domain, id); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDNSPlanRetentionProtectsJobIntentAndEvents(t *testing.T) {
	f := newMigrationPair(t)
	v := f.compare()
	a := f.submit(v, f.request(v, "create", 2))
	f.execute(a.JobID, "succeeded")
	agePlan(t, f.s, v.ID)
	r := &Runner{Store: f.s}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.s.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	keep := func() {
		t.Helper()
		if err := r.cleanup(f.ctx); err != nil {
			t.Fatal(err)
		}
		assertPlanRetained(t, f.s, v.ID, 2, 2, 2)
	}
	for _, state := range []string{"queued", "running", "retry", "partial", "unknown", "failed"} {
		exec("UPDATE jobs SET state=? WHERE id=?", state, a.JobID)
		keep()
	}
	exec("UPDATE jobs SET state='succeeded' WHERE id=?", a.JobID)
	for _, state := range []string{"unknown", "failed", "pending"} {
		exec("UPDATE dns_plan_items SET state=? WHERE plan_id=?", state, v.ID)
		keep()
	}
	exec("UPDATE jobs SET state='cancelled' WHERE id=?", a.JobID)
	keep()
	exec("UPDATE jobs SET state='succeeded' WHERE id=?", a.JobID)
	exec("UPDATE dns_plan_items SET state='success',updated_at=UTC_TIMESTAMP(6) WHERE plan_id=?", v.ID)
	keep()
	agePlan(t, f.s, v.ID)
	exec("UPDATE job_items SET state='unknown' WHERE job_id=?", a.JobID)
	keep()
	exec("UPDATE job_items SET state='succeeded' WHERE job_id=?", a.JobID)
	for _, id := range []string{v.JobID, a.JobID} {
		exec("UPDATE business_events SET dispatched_at=NULL WHERE event_key LIKE ?", "job:"+id+":%")
		keep()
		agePlan(t, f.s, v.ID)
	}
	key := "job:" + a.JobID + ":1:fixture"
	if err := f.s.EnqueueNotification(f.ctx, key, "fixture", map[string]string{"job_id": a.JobID}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.s.DB.Exec("DELETE FROM notification_outbox WHERE event_key=?", key) })
	keep()
	exec("UPDATE notification_outbox SET state='sent' WHERE event_key=?", key)
	exec("UPDATE jobs SET total=3 WHERE id=?", a.JobID)
	keep()
	exec("UPDATE jobs SET total=2 WHERE id=?", a.JobID)
	if err := r.cleanup(f.ctx); err != nil {
		t.Fatal(err)
	}
	assertPlanRetained(t, f.s, v.ID, 0, 0, 0)
}

func TestDNSPlanRetentionCancelled(t *testing.T) {
	for _, scenario := range []string{"queued", "after-first-write"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newMigrationPair(t)
			preview := fixture.compare()
			request := fixture.request(preview, "create", 2)
			accepted := fixture.submit(preview, request)
			writes := 0
			if scenario == "queued" {
				if err := fixture.s.CancelJob(fixture.ctx, accepted.JobID); err != nil {
					t.Fatal(err)
				}
			} else {
				fixture.pod.Fault = func(_ int, _ dns.ListOptions, page *dns.RecordPage) error {
					if page.Total > len(preview.dst.Records) {
						return fixture.s.CancelJob(fixture.ctx, accepted.JobID)
					}
					return nil
				}
				fixture.execute(accepted.JobID, "cancelled")
				writes = 1
			}
			fixture.assertWrites(writes, 0, 0)
			items, err := readPlanItems(fixture.ctx, fixture.s, preview.ID)
			if err != nil || len(items) != 2 || items[request.Keys[1]].State != "pending" {
				t.Fatal("missing unsent change", err)
			}
			runner := Runner{Store: fixture.s}
			cleanup := func() {
				t.Helper()
				if err := runner.cleanup(fixture.ctx); err != nil {
					t.Fatal(err)
				}
			}
			cleanup()
			assertPlanRetained(t, fixture.s, preview.ID, 2, 2, 2)
			agePlan(t, fixture.s, preview.ID)
			for _, state := range []string{"unknown", "running", "failed", "partial", "pending"} {
				if _, err = fixture.s.DB.Exec("UPDATE dns_plan_items SET state=? WHERE plan_id=? AND group_key=?", state, preview.ID, request.Keys[1]); err != nil {
					t.Fatal(err)
				}
				cleanup()
				if state != "pending" {
					assertPlanRetained(t, fixture.s, preview.ID, 2, 2, 2)
				}
			}
			assertPlanRetained(t, fixture.s, preview.ID, 0, 0, 0)
			fixture.assertWrites(writes, 0, 0)
		})
	}
}

func TestDNSPlanRetentionReclaimsSnapshotsWithoutHistory(t *testing.T) {
	fixture := newMigrationPair(t)
	first := fixture.compare()
	shared := fixture.compare()
	fixture.edit("mail", "192.0.2.99")
	latest := fixture.compare()
	old := time.Now().UTC().AddDate(-1, 0, 0)
	if _, err := fixture.s.DB.Exec("UPDATE zone_snapshots SET created_at=? WHERE domain_id IN (?,?)", old, fixture.source.ID, fixture.target.ID); err != nil {
		t.Fatal(err)
	}
	runner := Runner{Store: fixture.s}
	agePlan(t, fixture.s, first.ID)
	agePlan(t, fixture.s, latest.ID)
	if err := runner.cleanup(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	assertPlanRetained(t, fixture.s, first.ID, 0, 0, 0)
	assertPlanRetained(t, fixture.s, shared.ID, 1, 0, 2)
	assertPlanRetained(t, fixture.s, latest.ID, 0, 0, 0)
	if _, err := zoneplan.Load(fixture.ctx, fixture.s, fixture.target.ID, first.TargetSnapshotID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("expired version still exists", err)
	}
	if _, err := zoneplan.Load(fixture.ctx, fixture.s, fixture.target.ID, shared.TargetSnapshotID); err != nil {
		t.Fatal("shared payload was lost", err)
	}
	checkPayload := func(want int) {
		t.Helper()
		for _, query := range []string{"SELECT COUNT(*) FROM zone_snapshot_payloads WHERE id=?", "SELECT COUNT(*) FROM zone_snapshot_chunks WHERE snapshot_id=?"} {
			var count int
			if err := fixture.s.DB.QueryRow(query, first.TargetSnapshotID).Scan(&count); err != nil || count != want {
				t.Fatalf("%s got %d, want %d (%v)", query, count, want, err)
			}
		}
	}
	checkPayload(1)
	agePlan(t, fixture.s, shared.ID)
	if err := runner.cleanup(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	checkPayload(0)
	for domain, id := range map[string]string{fixture.source.ID: latest.SourceSnapshotID, fixture.target.ID: latest.TargetSnapshotID} {
		snapshot, err := zoneplan.Latest(fixture.ctx, fixture.s, domain)
		if err != nil || snapshot.ID != id {
			t.Fatal("lost latest good version", err)
		}
		var count int
		if err := fixture.s.DB.QueryRow("SELECT COUNT(*) FROM zone_snapshots WHERE domain_id=?", domain).Scan(&count); err != nil || count != 1 {
			t.Fatal("unexpected number of versions", count, err)
		}
	}
}

func TestDNSPlanRetentionSnapshotPolicy(t *testing.T) {
	fixture := newMigrationPair(t)
	domain := fixture.source
	save := func(source string, days int) string {
		t.Helper()
		snapshot, err := zoneplan.Save(fixture.ctx, fixture.s, domain, dnsfixture.Records(1), source)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = fixture.s.DB.Exec("UPDATE zone_snapshots SET created_at=? WHERE id=?", time.Now().UTC().AddDate(0, 0, -days), snapshot.ID); err != nil {
			t.Fatal(err)
		}
		return snapshot.ID
	}
	baseline := save("plan", 200)
	open := save("plan", 200)
	restore := save("plan", 200)
	manual := save("manual", 200)
	expired := save("plan", 181)
	recent := save("plan", 179)
	latest := save("plan", 200)
	save("cluster", 1)
	candidates, err := retentionIDs(fixture.s.DB.QueryContext(fixture.ctx, expiredPlanSnapshots+" AND z.domain_id=?", defaultHistoryRetentionDays, domain.ID))
	if err != nil || len(candidates) != 5 {
		t.Fatal("unexpected candidates before changing policy and adding references", candidates, err)
	}
	if err := EnsureHistoryPolicy(fixture.ctx, fixture.s, domain, fixture.p.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.s.DB.Exec("UPDATE zone_history_policies SET retention_days=180,baseline_id=? WHERE domain_id=?", baseline, domain.ID); err != nil {
		t.Fatal(err)
	}
	if err := zoneplan.Reference(fixture.ctx, fixture.s, open, "history_open", domain.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := QueueDNSPlan(fixture.ctx, fixture.s, fixture.p, DNSPlanRequest{Mode: "restore", TargetDomainID: domain.ID, SourceSnapshotID: restore}); err != nil {
		t.Fatal(err)
	}
	runner := Runner{Store: fixture.s}
	if err := runner.deletePlanSnapshots(fixture.ctx, candidates); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{baseline, open, restore, manual, recent, latest} {
		if _, err := zoneplan.Load(fixture.ctx, fixture.s, domain.ID, id); err != nil {
			t.Fatal("protected snapshot lost", id, err)
		}
	}
	if _, err := zoneplan.Load(fixture.ctx, fixture.s, domain.ID, expired); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("disabled history policy did not expire the old plan snapshot", err)
	}
}

func TestDNSPlanRetentionSnapshotBatch(t *testing.T) {
	fixture := newMigrationPair(t)
	domain := fixture.source
	old := time.Now().UTC().AddDate(0, 0, -31)
	for generation := 1; generation <= 103; generation++ {
		id, err := store.ID()
		if err != nil {
			t.Fatal(err)
		}
		status, created := "incomplete", old
		switch generation {
		case 102:
			status = "collecting"
		case 103:
			created = time.Now().UTC().AddDate(0, 0, -29)
		}
		if _, err := fixture.s.DB.Exec("INSERT INTO zone_snapshots(id,domain_id,account_id,provider,zone,source,status,generation,manifest_ciphertext,created_at) VALUES(?,?,?,?,?,'plan',?,?,'fixture',?)", id, domain.ID, domain.AccountID, domain.Provider, domain.ASCIIName, status, generation, created); err != nil {
			t.Fatal(err)
		}
	}
	runner := Runner{Store: fixture.s}
	for _, want := range []int{3, 2, 2} {
		if err := runner.cleanup(fixture.ctx); err != nil {
			t.Fatal(err)
		}
		var count, protected int
		if err := fixture.s.DB.QueryRow("SELECT COUNT(*),COUNT(CASE WHEN generation>=102 THEN 1 END) FROM zone_snapshots WHERE domain_id=?", domain.ID).Scan(&count, &protected); err != nil || count != want || protected != 2 {
			t.Fatalf("got %d versions (%d protected), want %d (2 protected): %v", count, protected, want, err)
		}
	}
}

func TestDNSPlanRetentionReverseDependency(t *testing.T) {
	f := newMigrationPair(t)
	v := f.compare()
	a := f.submit(v, f.request(v, "create", 2))
	f.execute(a.JobID, "succeeded")
	agePlan(t, f.s, v.ID)
	child, err := ReverseDNSPlan(f.ctx, f.s, f.p, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Store: f.s}
	cleanup := func() {
		t.Helper()
		if err := r.cleanup(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	cleanup()
	assertPlanRetained(t, f.s, v.ID, 2, 2, 2)
	assertPlanRetained(t, f.s, child.PlanID, 1, 0, 1)
	reverse := f.preview(child)
	if len(reverse.Reverse) != 2 {
		t.Fatal("missing reverse decisions")
	}
	cleanup()
	assertPlanRetained(t, f.s, v.ID, 2, 2, 2)
	agePlan(t, f.s, child.PlanID)
	// Either order of the two primary keys is possible.
	cleanup()
	cleanup()
	assertPlanRetained(t, f.s, v.ID, 0, 0, 0)
	assertPlanRetained(t, f.s, child.PlanID, 0, 0, 0)
	// Simulate a reverse request which read the parent before retention committed.
	_, err = queuePlan(f.ctx, f.s, f.p, DNSPlanRequest{Mode: "reverse", SourceDomainID: f.target.ID, TargetDomainID: f.target.ID, SourceSnapshotID: v.TargetSnapshotID}, v.ID, "", "")
	if !errors.Is(err, errPlanChanged) {
		t.Fatal("created child of removed plan", err)
	}
	if _, err = loadPlan(f.ctx, f.s, v.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	f.assertWrites(2, 0, 0)
}

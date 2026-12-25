package automation

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/notifications"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan/dnsfixture"
	mdns "github.com/miekg/dns"
)

type historyFixture struct {
	t        *testing.T
	s        *store.Store
	p        store.Principal
	d        store.Domain
	runner   *Runner
	provider *dnsfixture.Provider
}

func newHistoryFixture(t *testing.T) *historyFixture {
	t.Helper()
	s := workerStore(t)
	ctx := context.Background()
	f := &historyFixture{t: t, s: s, p: store.Principal{User: workerUser(t, s)}, runner: &Runner{Store: s}}
	a, err := s.SaveAccount(ctx, store.Account{Provider: "cloudflare", Name: "History fixture", Config: map[string]string{}}, true)
	if err != nil {
		t.Fatal(err)
	}
	f.d, err = s.AddDomain(ctx, store.Domain{AccountID: a.ID, Name: "example.test", ASCIIName: "example.test", ProviderDomainID: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	f.runner.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return f.provider, nil }
	if err = EnsureHistoryPolicy(ctx, s, f.d, f.p.User.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, q := range []string{
			"DELETE FROM zone_snapshot_refs WHERE snapshot_id IN (SELECT id FROM zone_snapshots WHERE domain_id=?)",
			"DELETE FROM zone_history_policies WHERE domain_id=?",
			"DELETE FROM zone_snapshots WHERE domain_id=?",
			"DELETE FROM zone_snapshot_payloads WHERE domain_id=?",
			"DELETE FROM audit_events WHERE domain_id=?",
			"DELETE FROM domains WHERE id=?",
		} {
			f.exec(q, f.d.ID)
		}
		f.exec("DELETE FROM provider_accounts WHERE id=?", a.ID)
	})
	return f
}
func (f *historyFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.s.DB.Exec(q, args...); err != nil {
		f.t.Fatal(err)
	}
}
func (f *historyFixture) save(records []dns.Record) zoneplan.Snapshot {
	f.t.Helper()
	z, err := zoneplan.Save(context.Background(), f.s, f.d, records, "manual")
	if err != nil {
		f.t.Fatal(err)
	}
	return z
}
func (f *historyFixture) baseline(records []dns.Record) zoneplan.Snapshot {
	f.t.Helper()
	z := f.save(records)
	if err := zoneplan.Reference(context.Background(), f.s, z.ID, "history_base", f.d.ID); err != nil {
		f.t.Fatal(err)
	}
	f.exec("UPDATE zone_history_policies SET baseline_id=?,notify_enabled=TRUE WHERE domain_id=?", z.ID, f.d.ID)
	return z
}
func (f *historyFixture) claim() store.Job {
	f.t.Helper()
	ctx := context.Background()
	j, err := QueueHistory(ctx, f.s, f.d, f.p)
	if err != nil {
		f.t.Fatal(err)
	}
	c, err := f.s.ClaimJob(ctx, "history-test", time.Minute)
	if err != nil || j.ID != c.ID {
		f.t.Fatal("claim", c.ID, j.ID, err)
	}
	return c
}
func (f *historyFixture) run(records []dns.Record, wantState string) store.Job {
	f.t.Helper()
	ctx := context.Background()
	f.exec("UPDATE zone_history_policies SET last_attempt_at=NULL WHERE domain_id=?", f.d.ID)
	f.provider = dnsfixture.New(f.d.Provider, records)
	j := f.claim()
	w := Worker{Store: f.s, Lease: time.Minute, Handlers: f.runner.Handlers()}
	w.execute(ctx, j)
	actual, err := f.s.Job(ctx, j.ID)
	if err != nil || actual.State != wantState {
		f.t.Fatalf("job state=%s, want=%s message=%s err=%v", actual.State, wantState, actual.ErrorMessage, err)
	}
	if c := f.provider.Counts(); c.Updates+c.Deletes+c.Creates != 0 {
		f.t.Fatalf("history wrote to DNS: %+v", c)
	}
	return actual
}
func (f *historyFixture) events() map[string]int {
	f.t.Helper()
	counts := map[string]int{}
	rows, err := f.s.DB.Query("SELECT id,payload_ciphertext FROM business_events WHERE event_key LIKE 'dns_snapshot_%' OR event_key LIKE 'history:capacity:%'")
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, enc string
		var notif notifications.Message
		if err = rows.Scan(&id, &enc); err != nil {
			f.t.Fatal(err)
		}
		if err = f.s.Decrypt("business-event:"+id, enc, &notif); err != nil {
			f.t.Fatal(err)
		}
		if notif.ResourceID == f.d.ID {
			raw, _ := json.Marshal(notif)
			if strings.Contains(string(raw), "private-token") || strings.Contains(string(raw), ".test") || strings.Contains(string(raw), "192.0.2.") {
				f.t.Fatalf("sensitive notification: %s", raw)
			}
			counts[notif.Event]++
		}
	}
	if err = rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return counts
}

func TestHistoryTwoSchedulersAndStaleConfiguration(t *testing.T) {
	f := newHistoryFixture(t)
	ctx := context.Background()
	f.provider = dnsfixture.New(f.d.Provider, dnsfixture.Records(1))
	f.exec("UPDATE zone_history_policies SET enabled=TRUE,next_run_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 MINUTE) WHERE domain_id=?", f.d.ID)
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- (&Runner{Store: f.s}).scheduleHistory(ctx) }()
	}
	for range 2 {
		if e := <-done; e != nil {
			t.Fatal(e)
		}
	}
	var count int
	if err := f.s.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE domain_id=? AND kind='dns_snapshot'", f.d.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal("duplicate schedules", count, err)
	}
	j, err := f.s.ClaimJob(ctx, "test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	w := Worker{Store: f.s, Lease: time.Minute, Handlers: f.runner.Handlers()}
	w.execute(ctx, j)
	if c := f.provider.Counts(); c.Reads != 2 || c.Updates+c.Creates+c.Deletes != 0 {
		t.Fatalf("expected one double-read scan, got %+v", c)
	}
	if _, err = zoneplan.Latest(ctx, f.s, f.d.ID); err != nil {
		t.Fatal(err)
	}
	// A second job is deferred by the account rate limiter before any remote read.
	j = f.claim()
	_, err = f.runner.captureHistory(ctx, j)
	var deferred *DeferredError
	if !errors.As(err, &deferred) || deferred.Error() == "" {
		t.Fatal("no throttle", err)
	}
	f.exec("UPDATE zone_history_policies SET enabled=FALSE,version=version+1 WHERE domain_id=?", f.d.ID)
	if _, err = f.runner.captureHistory(ctx, j); !errors.Is(err, store.ErrConflict) {
		t.Fatal("stale schedule accepted", err)
	}
	if f.provider.Counts().Reads != 2 {
		t.Fatal("stale execution touched provider")
	}
}

func TestHistoryNotificationLifecycleAndRetention(t *testing.T) {
	f := newHistoryFixture(t)
	ctx := context.Background()
	original := dnsfixture.Records(2)
	base := f.baseline(original)
	changed := dnsfixture.Records(2)
	changed[0].Value = "192.0.2.99"
	changed = append(changed, dns.Record{ID: "3", Type: "TXT", Name: "_challenge", Value: "private-token", TTL: 300, Enabled: true})
	f.run(changed, "succeeded")
	initial, err := zoneplan.Latest(ctx, f.s, f.d.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.run(changed, "succeeded")
	unprotected, err := zoneplan.Latest(ctx, f.s, f.d.ID)
	if err != nil {
		t.Fatal(err)
	}
	plan := f.save(changed)
	if err = zoneplan.Reference(ctx, f.s, plan.ID, "plan", "active"); err != nil {
		t.Fatal(err)
	}
	f.run(changed, "succeeded")
	latest, err := zoneplan.Latest(ctx, f.s, f.d.ID)
	if err != nil {
		t.Fatal(err)
	}
	events := f.events()
	if events["dns_snapshot_changed"] != 1 || events["dns_snapshot_recovered"] != 0 {
		t.Fatal(events)
	}
	alerts, err := HistoryAlerts(ctx, f.s, f.d.ID)
	if err != nil || len(alerts) != 2 || alerts[0].Status != "open" || !alerts[0].Notified {
		t.Fatal(alerts, err)
	}
	f.exec("UPDATE zone_snapshots SET created_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 40 DAY) WHERE domain_id=?", f.d.ID)
	p, err := ReadHistoryPolicy(ctx, f.s, f.d)
	if err != nil {
		t.Fatal(err)
	}
	if err = pruneHistory(ctx, f.s, p); err != nil {
		t.Fatal(err)
	}
	for _, z := range []zoneplan.Snapshot{base, initial, plan, latest} {
		if _, err = zoneplan.Load(ctx, f.s, f.d.ID, z.ID); err != nil {
			t.Fatal("lost protected snapshot", z.ID, err)
		}
	}
	if _, err = zoneplan.Load(ctx, f.s, f.d.ID, unprotected.ID); err == nil {
		t.Fatal("expired unreferenced snapshot survived")
	}
	f.run(nil, "failed")
	p, err = ReadHistoryPolicy(ctx, f.s, f.d)
	if err != nil || p.LastError == "" || p.BaselineID != base.ID || f.events()["dns_snapshot_recovered"] != 0 {
		t.Fatal("empty read reset baseline or event", p, err)
	}
	f.run(original, "succeeded")
	f.run(original, "succeeded")
	events = f.events()
	if events["dns_snapshot_changed"] != 1 || events["dns_snapshot_recovered"] != 1 {
		t.Fatal(events)
	}
	alerts, err = HistoryAlerts(ctx, f.s, f.d.ID)
	if err != nil || len(alerts) != 2 || alerts[0].Status != "recovered" || alerts[0].ClosedAt == "" {
		t.Fatal(alerts, err)
	}
}

func TestHistoryDelayedAlertsAndCapacity(t *testing.T) {
	f := newHistoryFixture(t)
	ctx := context.Background()
	original := dnsfixture.Records(1)
	base := f.baseline(original)
	changed := dnsfixture.Records(1)
	changed[0].Value = "192.0.2.77"
	f.exec("UPDATE zone_history_policies SET mute_until=DATE_ADD(UTC_TIMESTAMP(6),INTERVAL 2 HOUR) WHERE domain_id=?", f.d.ID)
	f.run(changed, "succeeded")
	f.exec("UPDATE zone_history_alerts SET ignore_until=DATE_ADD(UTC_TIMESTAMP(6),INTERVAL 1 HOUR) WHERE domain_id=?", f.d.ID)
	f.exec("UPDATE zone_history_policies SET mute_until=NULL WHERE domain_id=?", f.d.ID)
	f.run(changed, "succeeded")
	if len(f.events()) != 0 {
		t.Fatal("maintenance ignored")
	}
	f.exec("UPDATE zone_history_alerts SET ignore_until=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 HOUR) WHERE domain_id=?", f.d.ID)
	f.run(changed, "succeeded")
	if f.events()["dns_snapshot_changed"] != 1 {
		t.Fatal("expired mute still active")
	}
	f.exec("UPDATE zone_snapshot_payloads SET size_bytes=? WHERE domain_id=?", zoneplan.BudgetBytes, f.d.ID)
	f.run(original, "failed")
	f.run(original, "failed")
	events := f.events()
	if events["dns_snapshot_capacity"] != 1 || events["dns_snapshot_recovered"] != 0 {
		t.Fatal(events)
	}
	p, err := ReadHistoryPolicy(ctx, f.s, f.d)
	if err != nil || p.BaselineID != base.ID || !strings.Contains(p.LastError, "容量") {
		t.Fatal(p, err)
	}
}

func TestHistoryAuditMatchRequiresExactRecord(t *testing.T) {
	f := newHistoryFixture(t)
	ctx := context.Background()
	base := f.baseline(dnsfixture.Records(2))
	changed := dnsfixture.Records(2)
	changed[0].Value = "192.0.2.10"
	changed[1].Value = "192.0.2.11"
	// A same-time audit on another record must not identify the second change.
	for _, rr := range changed {
		version := dns.RecordVersion(changed[0])
		if err := f.s.Audit(ctx, f.p.User.ID, "record.update", "record", rr.ID, f.d.ID, "", map[string]string{"version": version}); err != nil {
			t.Fatal(err)
		}
	}
	f.exec("UPDATE audit_events SET created_at=? WHERE domain_id=?", *base.CompletedAt, f.d.ID)
	f.run(changed, "succeeded")
	latest, err := zoneplan.Latest(ctx, f.s, f.d.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.exec("DELETE FROM audit_events WHERE domain_id=?", f.d.ID)
	diff, err := HistoryDiff(ctx, f.s, base, latest)
	if err != nil || len(diff) != 2 || diff[0].Source != "known" || diff[1].Source != "unknown" {
		t.Fatal(diff, err)
	}
	alerts, err := HistoryAlerts(ctx, f.s, f.d.ID)
	if err != nil || len(alerts) != 1 || alerts[0].Key != diff[1].Key {
		t.Fatal(alerts, err)
	}
}

func TestHistoryDoHStoredSeparatelyAndStaleLease(t *testing.T) {
	f := newHistoryFixture(t)
	ctx := context.Background()
	priority := 10
	record := dns.Record{ID: "1", Name: "@", Type: "MX", Value: "mx.example.test", Enabled: true, Priority: &priority, TTL: 300}
	base := f.baseline([]dns.Record{record})
	record.Value = "other.example.test"
	z := f.save([]dns.Record{record})
	f.exec("UPDATE zone_history_policies SET doh_enabled=TRUE WHERE domain_id=?", f.d.ID)
	p, err := ReadHistoryPolicy(ctx, f.s, f.d)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		question := new(mdns.Msg)
		if question.Unpack(raw) != nil {
			t.Error("invalid query")
			return
		}
		msg := new(mdns.Msg).SetReply(question)
		old, _ := mdns.NewRR("example.test. 60 IN MX 10 mx.example.test.")
		msg.Answer = []mdns.RR{old}
		reply, _ := msg.Pack()
		w.Write(reply)
	}))
	defer server.Close()
	job := f.claim()
	resolver := historyResolver{endpoint: server.URL, client: server.Client()}
	if err = f.runner.recordHistory(ctx, job, p, z, resolver); err != nil {
		t.Fatal(err)
	}
	diff, err := HistoryDiff(ctx, f.s, base, z)
	if err != nil || len(diff) != 1 || diff[0].PublicStatus != "pending" || diff[0].Change != "modified" || diff[0].Source != "unknown" {
		t.Fatal(diff, err)
	}
	stale := job
	stale.FencingToken++
	if _, err = f.runner.captureHistory(ctx, stale); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatal("stale lease accepted", err)
	}
	if err = f.s.CancelJob(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.runner.captureHistory(ctx, job); !errors.Is(err, store.ErrCancelled) {
		t.Fatal("cancelled job executed", err)
	}
}

func TestHistoryRestartAndNotificationPause(t *testing.T) {
	f := newHistoryFixture(t)
	ctx := context.Background()
	base := f.baseline(dnsfixture.Records(1))
	records := dnsfixture.Records(1)
	records[0].Value = "192.0.2.129"
	f.provider = dnsfixture.New(f.d.Provider, records)
	original := f.claim()
	if _, err := f.runner.captureHistory(ctx, original); err != nil {
		t.Fatal(err)
	}
	// Simulate a worker dying after committing the event but before CompleteJob.
	f.exec("UPDATE jobs SET lease_until=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 MINUTE) WHERE id=?", original.ID)
	resumed, err := f.s.ClaimJob(ctx, "history-restart", time.Minute)
	if err != nil || resumed.ID != original.ID || len(resumed.Checkpoint) == 0 {
		t.Fatal("capture checkpoint missing", err)
	}
	if _, err = f.runner.captureHistory(ctx, resumed); err != nil {
		t.Fatal(err)
	}
	if f.provider.Counts().Reads != 2 || f.events()["dns_snapshot_changed"] != 1 {
		t.Fatal("capture or event duplicated")
	}
	event := notifications.Message{ResourceID: f.d.ID, Event: "dns_snapshot_changed", Data: map[string]any{"baseline_id": base.ID}}
	if ok, e := f.runner.notificationCurrent(ctx, event); e != nil || !ok {
		t.Fatal("fresh alert skipped", e)
	}
	f.exec("UPDATE zone_history_policies SET notify_enabled=FALSE WHERE domain_id=?", f.d.ID)
	if ok, e := f.runner.notificationCurrent(ctx, event); e != nil || ok {
		t.Fatal("delivery after pause", e)
	}
	f.exec("UPDATE zone_history_policies SET notify_enabled=TRUE,baseline_id='' WHERE domain_id=?", f.d.ID)
	if ok, e := f.runner.notificationCurrent(ctx, event); e != nil || ok {
		t.Fatal("delivery against old baseline", e)
	}
}

func TestHistoryRevokeDuringRead(t *testing.T) {
	f := newHistoryFixture(t)
	ctx := context.Background()
	before := f.baseline(dnsfixture.Records(1))
	f.provider = dnsfixture.New(f.d.Provider, dnsfixture.Records(2))
	f.provider.Fault = func(call int, _ dns.ListOptions, _ *dns.RecordPage) error {
		if call == 2 {
			f.exec("UPDATE users SET enabled=FALSE WHERE id=?", f.p.User.ID)
		}
		return nil
	}
	j := f.claim()
	if _, e := f.runner.captureHistory(ctx, j); !errors.Is(e, store.ErrForbidden) {
		t.Fatal("revoked job returned", e)
	}
	after, err := zoneplan.Latest(ctx, f.s, f.d.ID)
	if err != nil || after.ID != before.ID || len(f.events()) != 0 {
		t.Fatal("revoked capture published", err)
	}
}

func TestHistoryKnownWriteDoesNotMaskLaterReappearance(t *testing.T) {
	f := newHistoryFixture(t)
	ctx := context.Background()
	before := f.baseline(dnsfixture.Records(1))
	changed := dnsfixture.Records(1)
	changed[0].Value = "192.0.2.86"
	if err := f.s.Audit(ctx, f.p.User.ID, "record.update", "record", changed[0].ID, f.d.ID, "", map[string]string{"version": dns.RecordVersion(changed[0])}); err != nil {
		t.Fatal(err)
	}
	f.exec("UPDATE audit_events SET created_at=? WHERE domain_id=?", *before.CompletedAt, f.d.ID)
	f.run(changed, "succeeded")
	f.run(changed, "succeeded")
	if len(f.events()) != 0 {
		t.Fatal("known update marked unknown on second observation")
	}
	f.run(dnsfixture.Records(1), "succeeded")
	f.run(changed, "succeeded")
	if f.events()["dns_snapshot_changed"] != 1 {
		t.Fatal("an old receipt masked an external change")
	}
}

func TestHistoryNearCapacityWarnsBeforeHardLimit(t *testing.T) {
	f := newHistoryFixture(t)
	original := dnsfixture.Records(1)
	f.baseline(original)
	f.exec("UPDATE zone_snapshot_payloads SET size_bytes=? WHERE domain_id=?", zoneplan.BudgetBytes*91/100, f.d.ID)
	f.run(original, "succeeded")
	f.run(original, "succeeded")
	if f.events()["dns_snapshot_capacity"] != 1 {
		t.Fatal("capacity warning missing or duplicated")
	}
}

func TestHistoryRestorePreviewOnly(t *testing.T) {
	f := newHistoryFixture(t)
	ctx := context.Background()
	historical := f.save(dnsfixture.Records(2))
	live := dnsfixture.Records(3)[1:]
	f.provider = dnsfixture.New(f.d.Provider, live)
	q := DNSPlanRequest{Mode: "restore", SourceSnapshotID: historical.ID, TargetDomainID: f.d.ID}
	reader := workerUser(t, f.s)
	reader.Role = "user"
	f.exec("UPDATE users SET role='user' WHERE id=?", reader.ID)
	f.exec(`INSERT INTO domain_grants(user_id,domain_id,permissions) VALUES(?,?,'["dns:read"]')`, reader.ID, f.d.ID)
	if _, err := QueueDNSPlan(ctx, f.s, store.Principal{User: reader}, q); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("reader requested restore", err)
	}
	accepted, err := QueueDNSPlan(ctx, f.s, f.p, q)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.exec("DELETE FROM dns_plans WHERE id=?", accepted.PlanID) })
	j, err := f.s.ClaimJob(ctx, "history-restore", time.Minute)
	if err != nil || j.ID != accepted.JobID {
		t.Fatal("missing preview", err)
	}
	worker := Worker{Store: f.s, Lease: time.Minute, Handlers: f.runner.Handlers()}
	worker.execute(ctx, j)
	plan, err := loadPlan(ctx, f.s, accepted.PlanID)
	if err != nil || plan.Status != "ready" || plan.Mode != "restore" || plan.SourceSnapshotID != historical.ID {
		t.Fatal("invalid restore plan", plan.Status, err)
	}
	view, err := plan.view(ctx, f.s)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, g := range view.diff {
		action, _ := view.action(g)
		seen[g.Kind] = action
	}
	if seen["add"] != "create" || seen["target_only"] != "skip" || seen["same"] != "skip" {
		t.Fatal("unsafe restore", seen)
	}
	if c := f.provider.Counts(); c.Reads != 2 || c.Creates+c.Deletes+c.Updates != 0 {
		t.Fatal("unexpected DNS operations", c)
	}
	// History cleanup must respect both source and target pins held by the plan.
	f.exec("UPDATE zone_snapshots SET created_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 35 DAY) WHERE domain_id=?", f.d.ID)
	policy, err := ReadHistoryPolicy(ctx, f.s, f.d)
	if err != nil {
		t.Fatal(err)
	}
	if err = pruneHistory(ctx, f.s, policy); err != nil {
		t.Fatal(err)
	}
	if _, err = plan.view(ctx, f.s); err != nil {
		t.Fatal("active restore lost its input", err)
	}
}

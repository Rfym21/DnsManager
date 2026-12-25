package automation

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan/dnsfixture"
)

type migrationPair struct {
	t              *testing.T
	ctx            context.Context
	s              *store.Store
	p              store.Principal
	source, target store.Domain
	cf, pod        *dnsfixture.Provider
	worker         Worker
}

func newMigrationPair(t *testing.T) *migrationPair {
	t.Helper()
	s := workerStore(t)
	f := &migrationPair{t: t, ctx: t.Context(), s: s, p: store.Principal{User: workerUser(t, s)}, source: planDomain(t, s, "cloudflare"), target: planDomain(t, s, "dnspod")}
	f.cf, f.pod = dnsfixture.Pair()
	t.Cleanup(func() {
		for _, d := range []store.Domain{f.source, f.target} {
			for _, stmt := range []string{
				"DELETE FROM zone_snapshot_refs WHERE snapshot_id IN (SELECT id FROM zone_snapshots WHERE domain_id=?)",
				"DELETE FROM dns_plans WHERE target_domain_id=?",
				"DELETE FROM zone_snapshots WHERE domain_id=?",
				"DELETE FROM zone_snapshot_payloads WHERE domain_id=?",
				"DELETE FROM audit_events WHERE domain_id=?",
			} {
				if _, err := s.DB.Exec(stmt, d.ID); err != nil {
					t.Error(err)
				}
			}
		}
	})
	runner := Runner{Store: s, DNSFactory: func(provider string, _ map[string]string, remote, name string) (dns.Provider, error) {
		if name == f.source.ASCIIName && provider == f.source.Provider && remote == f.source.ProviderDomainID {
			return f.cf, nil
		}
		if name == f.target.ASCIIName && provider == f.target.Provider && remote == f.target.ProviderDomainID {
			return f.pod, nil
		}
		return nil, store.ErrForbidden
	}}
	f.worker = Worker{Store: s, Lease: time.Minute, Handlers: runner.Handlers()}
	direction := f.source.AccountID + "/" + f.source.ID + ">" + f.target.AccountID + "/" + f.target.ID
	t.Setenv("DNS_PLAN_CREATE_ALLOW", direction)
	t.Setenv("DNS_PLAN_CHANGE_ALLOW", "")
	return f
}

func (f *migrationPair) execute(id, want string) store.Job {
	f.t.Helper()
	job, err := f.s.ClaimJob(f.ctx, "dns-plan-test", time.Minute)
	if err != nil || job.ID != id {
		f.t.Fatal("claim", id, job.ID, err)
	}
	f.worker.execute(f.ctx, job)
	j, err := f.s.Job(f.ctx, id)
	if err != nil || j.State != want {
		f.t.Fatalf("%s got %s, want %s: %s %v", job.Kind, j.State, want, j.ErrorMessage, err)
	}
	return j
}
func (f *migrationPair) preview(a DNSPlanAccepted) planView {
	f.t.Helper()
	f.execute(a.JobID, "succeeded")
	saved, err := loadPlan(f.ctx, f.s, a.PlanID)
	if err != nil || saved.Status != "ready" || saved.Version == "" {
		f.t.Fatal(saved.Status, err)
	}
	v, err := saved.view(f.ctx, f.s)
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}
func (f *migrationPair) compare() planView {
	f.t.Helper()
	a, err := QueueDNSPlan(f.ctx, f.s, f.p, DNSPlanRequest{SourceDomainID: f.source.ID, TargetDomainID: f.target.ID})
	if err != nil {
		f.t.Fatal(err)
	}
	return f.preview(a)
}
func (f *migrationPair) assertWrites(created, updated, deleted int) {
	f.t.Helper()
	c, d := f.cf.Counts(), f.pod.Counts()
	if c.Creates+c.Updates+c.Deletes+c.Retries != 0 || d.Creates != created || d.Updates != updated || d.Deletes != deleted || d.Retries != 0 {
		f.t.Fatalf("source=%+v target=%+v", c, d)
	}
}
func (f *migrationPair) request(v planView, action string, n int) DNSPlanApply {
	f.t.Helper()
	q := DNSPlanApply{Version: v.Version, IdempotencyKey: v.ID, Confirm: true, ConfirmRisk: action != "create"}
	for _, g := range v.diff {
		if a, _ := v.action(g); a == action {
			q.Keys = append(q.Keys, g.Key)
		}
	}
	if len(q.Keys) != n {
		f.t.Fatalf("%s %s got %d groups, want %d, summary=%v", v.Mode, action, len(q.Keys), n, v.Summary)
	}
	return q
}
func (f *migrationPair) guard(n int) func(*database.Tx, DNSPlanImpact) error {
	return func(_ *database.Tx, i DNSPlanImpact) error {
		if i.Target.ID != f.target.ID || len(i.Changes) != n || len(i.Snapshot) == 0 || i.JobID == "" {
			return errors.New("incomplete risk context")
		}
		return nil
	}
}
func (f *migrationPair) submit(v planView, q DNSPlanApply) DNSPlanAccepted {
	f.t.Helper()
	a, err := SubmitDNSPlan(f.ctx, f.s, f.p, v.ID, q, f.guard(len(q.Keys)))
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}
func (f *migrationPair) targetRecord(name string) dns.Record {
	f.t.Helper()
	live, err := zoneplan.Read(f.ctx, f.target, f.pod)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, r := range live {
		if r.Name == name {
			return r
		}
	}
	f.t.Fatalf("missing %s", name)
	return dns.Record{}
}
func (f *migrationPair) edit(name, value string) dns.Record {
	f.t.Helper()
	r := f.targetRecord(name)
	r.Value = value
	r, err := f.pod.UpdateRecord(f.ctx, r.ID, r)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func TestDNSPlanWorkerPair(t *testing.T) {
	f := newMigrationPair(t)
	v := f.compare()
	if len(v.diff) != 6 || !maps.Equal(v.Summary, map[string]int{"same": 1, "add": 2, "conflict": 1, "unsupported": 1, "target_only": 1}) {
		t.Fatal(v.Summary)
	}
	f.assertWrites(0, 0, 0)
	q := f.request(v, "create", 2)
	stale := q
	stale.Version = "previous-version"
	if _, err := SubmitDNSPlan(f.ctx, f.s, f.p, v.ID, stale, f.guard(2)); !errors.Is(err, errPlanChanged) {
		t.Fatal(err)
	}
	a := f.submit(v, q)
	if b := f.submit(v, q); b != a {
		t.Fatal("replay generated another job")
	}
	f.execute(a.JobID, "succeeded")
	f.assertWrites(2, 0, 0)
	q.Keys = slices.Clone(q.Keys)
	slices.Reverse(q.Keys)
	if b := f.submit(v, q); b != a {
		t.Fatal("reversed selection replay diverged")
	}
	if f.targetRecord("mail").Value != "192.0.2.21" || f.targetRecord("legacy").Value != "keep" {
		t.Fatal("untouched records changed")
	}
	next := f.compare()
	if next.Summary["add"] != 0 || next.Summary["same"] != 3 {
		t.Fatal(next.Summary)
	}
	f.request(next, "create", 0)
	f.assertWrites(2, 0, 0)
	t.Logf("repeated preview source=%+v target=%+v", f.cf.Counts(), f.pod.Counts())
}

func TestDNSPlanWorkerDNSPodToCloudflare(t *testing.T) {
	fixture := newMigrationPair(t)
	fixture.source, fixture.target = fixture.target, fixture.source
	fixture.cf, fixture.pod = fixture.pod, fixture.cf
	t.Setenv("DNS_PLAN_CREATE_ALLOW", fixture.source.AccountID+"/"+fixture.source.ID+">"+fixture.target.AccountID+"/"+fixture.target.ID)
	preview := fixture.compare()
	if preview.SourceProvider != "dnspod" || preview.TargetProvider != "cloudflare" {
		t.Fatal("incorrect migration direction")
	}
	fixture.assertWrites(0, 0, 0)
	request := fixture.request(preview, "create", 1)
	accepted := fixture.submit(preview, request)
	fixture.execute(accepted.JobID, "succeeded")
	if record := fixture.targetRecord("legacy"); record.Type != "TXT" || record.Value != "keep" {
		t.Fatal("TXT record was not copied intact")
	}
	if fixture.submit(preview, request) != accepted {
		t.Fatal("replay generated another job")
	}
	fixture.request(fixture.compare(), "create", 0)
	fixture.assertWrites(1, 0, 0)
	fixture.allowRestore()
	reverse, err := ReverseDNSPlan(fixture.ctx, fixture.s, fixture.p, preview.ID)
	if err != nil {
		t.Fatal(err)
	}
	restore := fixture.preview(reverse)
	deletion := fixture.request(restore, "delete", 1)
	if deletion.Keys[0] != request.Keys[0] {
		t.Fatal("reverse selected a different group")
	}
	fixture.assertWrites(1, 0, 0)
	fixture.execute(fixture.submit(restore, deletion).JobID, "succeeded")
	live, err := zoneplan.Read(fixture.ctx, fixture.target, fixture.pod)
	if err != nil || !equalPlanRows(live, preview.dst.Records) {
		t.Fatal("original Cloudflare zone was not restored", err)
	}
	fixture.assertWrites(1, 0, 1)
}

func TestDNSPlanWorkerRejectsDrift(t *testing.T) {
	f := newMigrationPair(t)
	p2 := store.Principal{User: workerUser(t, f.s)}
	v := f.compare()
	q := f.request(v, "create", 2)
	type outcome struct {
		a   DNSPlanAccepted
		err error
	}
	c := make(chan outcome, 2)
	start := make(chan struct{})
	for _, p := range []store.Principal{f.p, p2} {
		go func() { <-start; a, err := SubmitDNSPlan(f.ctx, f.s, p, v.ID, q, f.guard(2)); c <- outcome{a, err} }()
	}
	close(start)
	accepted, rejected := <-c, <-c
	if accepted.err != nil {
		accepted, rejected = rejected, accepted
	}
	if accepted.err != nil || !errors.Is(rejected.err, errPlanClaimed) {
		t.Fatalf("contending plan submissions %v / %v", accepted.err, rejected.err)
	}
	var n int
	if err := f.s.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE resource_id=? AND kind=?", v.ID, applyKind).Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	f.edit("mail", "192.0.2.99")
	j := f.execute(accepted.a.JobID, "failed")
	if !strings.Contains(j.ErrorMessage, "重新采集") || f.targetRecord("mail").Value != "192.0.2.99" {
		t.Fatal("stale plan response", j.ErrorMessage)
	}
	f.assertWrites(0, 1, 0)
}

func (f *migrationPair) allowRestore() {
	f.t.Helper()
	target := f.target.AccountID + "/" + f.target.ID
	f.t.Setenv("DNS_PLAN_CHANGE_ALLOW", target+">"+target)
}
func (f *migrationPair) expectDenied(p store.Principal, v planView, q DNSPlanApply, want error) {
	f.t.Helper()
	if _, err := SubmitDNSPlan(f.ctx, f.s, p, v.ID, q, f.guard(len(q.Keys))); !errors.Is(err, want) {
		f.t.Fatalf("want %v, got %v", want, err)
	}
}
func TestDNSPlanWorkerReverseUnchangedOnly(t *testing.T) {
	f := newMigrationPair(t)
	v := f.compare()
	f.execute(f.submit(v, f.request(v, "create", 2)).JobID, "succeeded")
	edited := f.edit("api", "2001:db8::99")
	restricted := f.p
	restricted.DomainID = f.target.ID
	if _, err := ReverseDNSPlan(f.ctx, f.s, restricted, v.ID); !errors.Is(err, store.ErrForbidden) {
		t.Fatal(err)
	}
	a, err := ReverseDNSPlan(f.ctx, f.s, f.p, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	reverse := f.preview(a)
	if reverse.ParentID != v.ID || reverse.Mode != "reverse" || reverse.SourceSnapshotID != v.TargetSnapshotID || reverse.Summary["conflict"] != 1 {
		t.Fatal(reverse.Summary)
	}
	q := f.request(reverse, "delete", 1)
	tampered := q
	tampered.Keys = slices.Clone(q.Keys)
	for _, g := range reverse.diff {
		switch g.Name {
		case "api.example.test":
			if a, _ := reverse.action(g); g.Kind != "conflict" || a != "skip" {
				t.Fatal(g.Kind, a)
			}
			tampered.Keys = append(tampered.Keys, g.Key)
		case "static.example.test":
			if g.Key != q.Keys[0] {
				t.Fatal("wrong reversal target")
			}
		}
	}
	if len(tampered.Keys) != 2 {
		t.Fatal("did not find externally modified group")
	}
	f.expectDenied(f.p, reverse, q, errPlanDisabled)
	f.allowRestore()
	f.expectDenied(restricted, reverse, q, store.ErrForbidden)
	f.expectDenied(f.p, reverse, tampered, errSelection)
	noRisk := q
	noRisk.ConfirmRisk = false
	f.expectDenied(f.p, reverse, noRisk, errPlanConfirm)
	f.assertWrites(2, 1, 0)
	f.execute(f.submit(reverse, q).JobID, "succeeded")
	if now := f.targetRecord("api"); now.Value != edited.Value || now.ID != edited.ID || now.Version != edited.Version {
		t.Fatal("modified record changed during reverse")
	}
	live, err := zoneplan.Read(f.ctx, f.target, f.pod)
	if err != nil || len(live) != 4 {
		t.Fatal(len(live), err)
	}
	for _, r := range live {
		if r.Name == "static" {
			t.Fatal("unchanged group was not reversed")
		}
	}
	f.assertWrites(2, 1, 1)
}

func TestDNSPlanWorkerRestoreAndReverseUpdate(t *testing.T) {
	f := newMigrationPair(t)
	base := f.compare()
	prior := f.targetRecord("mail")
	changed := f.edit("mail", "192.0.2.99")
	q := DNSPlanRequest{Mode: "restore", TargetDomainID: f.target.ID, SourceSnapshotID: base.SourceSnapshotID}
	if _, err := QueueDNSPlan(f.ctx, f.s, f.p, q); !errors.Is(err, errInvalidPlan) {
		t.Fatal("cross-domain history accepted", err)
	}
	q.SourceSnapshotID = base.TargetSnapshotID
	a, err := QueueDNSPlan(f.ctx, f.s, f.p, q)
	if err != nil {
		t.Fatal(err)
	}
	restore := f.preview(a)
	if restore.Mode != "restore" || restore.Summary["conflict"] != 1 || restore.Summary["same"] != 2 {
		t.Fatal(restore.Summary)
	}
	f.assertWrites(0, 1, 0)
	f.allowRestore()
	f.execute(f.submit(restore, f.request(restore, "update", 1)).JobID, "succeeded")
	if now := f.targetRecord("mail"); now.Value != prior.Value || now.ID != prior.ID || now.Version == prior.Version {
		t.Fatal("restore failed to retain record identity")
	}
	undo, err := ReverseDNSPlan(f.ctx, f.s, f.p, restore.ID)
	if err != nil {
		t.Fatal(err)
	}
	reverse := f.preview(undo)
	f.assertWrites(0, 2, 0)
	f.execute(f.submit(reverse, f.request(reverse, "update", 1)).JobID, "succeeded")
	if now := f.targetRecord("mail"); now.Value != changed.Value || now.ID != changed.ID {
		t.Fatal("wrong update reversed")
	}
	f.assertWrites(0, 3, 0)
}

func TestDNSPlanWorkerRevocation(t *testing.T) {
	f := newMigrationPair(t)
	f.p.Token = true
	f.p.Scopes = []string{"dns:read", "dns:write"}
	f.p.TokenHash, _ = store.ID()
	if _, err := f.s.DB.Exec(`INSERT INTO api_tokens(id,user_id,name,token_hash,scopes,created_at,expires_at) VALUES(?,?,'plan',?,'["dns:read","dns:write"]',UTC_TIMESTAMP(6),?)`, f.p.User.ID, f.p.User.ID, f.p.TokenHash, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.s.DB.Exec("DELETE FROM api_tokens WHERE user_id=?", f.p.User.ID) })
	v := f.compare()
	a := f.submit(v, f.request(v, "create", 2))
	job, err := f.s.Job(f.ctx, a.JobID)
	if err != nil || !CanDNSPlanJob(f.ctx, f.s, f.p, job) {
		t.Fatal(err)
	}
	revoked := false
	f.pod.Fault = func(_ int, _ dns.ListOptions, page *dns.RecordPage) error {
		// The first successful create increases the target zone from three to four rows.
		if page.Total == 4 && !revoked {
			revoked = true
			_, err := f.s.DB.Exec("DELETE FROM api_tokens WHERE user_id=?", f.p.User.ID)
			return err
		}
		return nil
	}
	j := f.execute(a.JobID, "partial")
	if !revoked || CanDNSPlanJob(f.ctx, f.s, f.p, j) {
		t.Fatal("job still visible with revoked token")
	}
	items, err := readPlanItems(f.ctx, f.s, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	confirmed := 0
	for _, it := range items {
		if it.Owned && it.State == "success" && len(it.Observed) == 1 {
			confirmed++
		}
	}
	if confirmed != 1 {
		t.Fatal("lost first confirmation", confirmed)
	}
	f.assertWrites(1, 0, 0)
}

func TestDNSPlanWorkerIncomplete(t *testing.T) {
	f := newMigrationPair(t)
	base := f.compare()
	f.cf = dnsfixture.New("cloudflare", dnsfixture.Records(1001))
	f.cf.Fault = func(_ int, opts dns.ListOptions, page *dns.RecordPage) error {
		if opts.Page == 5 {
			page.Rows = nil
		}
		return nil
	}
	a, err := QueueDNSPlan(f.ctx, f.s, f.p, DNSPlanRequest{SourceDomainID: f.source.ID, TargetDomainID: f.target.ID})
	if err != nil {
		t.Fatal(err)
	}
	f.execute(a.JobID, "failed")
	latest, err := zoneplan.Latest(f.ctx, f.s, f.source.ID)
	if err != nil || latest.ID != base.SourceSnapshotID {
		t.Fatal("trusted snapshot overwritten", err)
	}
	var state string
	var pages int
	if err := f.s.DB.QueryRow("SELECT status,page_count FROM zone_snapshots WHERE domain_id=? ORDER BY generation DESC LIMIT 1", f.source.ID).Scan(&state, &pages); err != nil || state != "incomplete" || pages != 4 {
		t.Fatal(state, pages, err)
	}
	if _, err := SubmitDNSPlan(f.ctx, f.s, f.p, a.PlanID, f.request(base, "create", 2), f.guard(2)); !errors.Is(err, errPlanChanged) {
		t.Fatal("unverified snapshot became actionable", err)
	}
	f.assertWrites(0, 0, 0)
}

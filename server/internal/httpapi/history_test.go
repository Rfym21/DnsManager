package httpapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan/dnsfixture"
)

func historyAPIDomain(t *testing.T, a *API) store.Domain {
	t.Helper()
	ctx := context.Background()
	account, err := a.Store.SaveAccount(ctx, store.Account{Provider: "dnspod", Name: "History", Config: map[string]string{}}, true)
	if err != nil {
		t.Fatal(err)
	}
	d, err := a.Store.AddDomain(ctx, store.Domain{AccountID: account.ID, ProviderDomainID: account.ID, Name: "example.test", ASCIIName: "example.test"})
	if err != nil {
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
			if _, e := a.Store.DB.Exec(q, d.ID); e != nil {
				t.Error(e)
			}
		}
		if _, e := a.Store.DB.Exec("DELETE FROM provider_accounts WHERE id=?", account.ID); e != nil {
			t.Error(e)
		}
	})
	return d
}

func TestHistoryAPIAuthorityAndComparison(t *testing.T) {
	a := testAPI(t)
	ctx := context.Background()
	admin, adminSession, csrf := testUser(t, a, "admin")
	reader, readSession, readCSRF := testUser(t, a, "restricted")
	d := historyAPIDomain(t, a)
	other := historyAPIDomain(t, a)
	prefix := "/api/v1/domains/" + d.ID
	path := prefix + "/snapshots"
	check := func(w *httptest.ResponseRecorder, status int) string {
		t.Helper()
		if w.Code != status {
			t.Fatalf("expected %d got %d %s", status, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	records := dnsfixture.Records(1)
	base, err := zoneplan.Save(ctx, a.Store, d, records, "manual")
	if err != nil {
		t.Fatal(err)
	}
	records = append(records, dns.Record{ID: "2", Name: "_acme-challenge", Type: "TXT", Value: "private-token", Enabled: true, TTL: 300})
	current, err := zoneplan.Save(ctx, a.Store, d, records, "manual")
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := zoneplan.Save(ctx, a.Store, d, records, "cluster")
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := zoneplan.Save(ctx, a.Store, other, records, "manual")
	if err != nil {
		t.Fatal(err)
	}
	check(requestAPI(a, "GET", path, readSession, "", nil), 403)
	if _, err = a.Store.DB.Exec(`INSERT INTO domain_grants(user_id,domain_id,permissions) VALUES(?,?,'["dns:read"]')`, reader.ID, d.ID); err != nil {
		t.Fatal(err)
	}
	raw := check(requestAPI(a, "GET", path+"?page=1&page_size=1", readSession, "", nil), 200)
	var timeline SnapshotTimeline
	if err = json.Unmarshal([]byte(raw), &timeline); err != nil || timeline.CanManage || timeline.CanRestore || timeline.LatestID != current.ID || timeline.Policy.Enabled || timeline.Policy.Notify || timeline.Policy.DoH || timeline.Policy.IntervalHours != 6 || timeline.Policy.RetentionDays != 30 || len(timeline.Items) != 1 || timeline.Pagination["total"] != 2 || strings.Contains(raw, "private-token") {
		t.Fatal(raw, err)
	}
	compare := func(to string) string { return path + "/diff?from=" + base.ID + "&to=" + to }
	raw = check(requestAPI(a, "GET", compare(current.ID), readSession, "", nil), 200)
	if strings.Contains(raw, "private-token") || !strings.Contains(raw, "已脱敏") || !strings.Contains(raw, "added") {
		t.Fatal(raw)
	}
	for _, id := range []string{foreign.ID, cluster.ID, ""} {
		check(requestAPI(a, "GET", compare(id), readSession, "", nil), 422)
	}
	for _, suffix := range []string{"/baselines", "/snapshots", "/snapshots/policy", "/snapshots/ignore"} {
		check(requestAPI(a, "POST", prefix+suffix, readSession, readCSRF, struct{}{}), 403)
	}
	check(requestAPI(a, "POST", path, adminSession, "", struct{}{}), 403)
	if _, err = a.Store.DB.Exec("UPDATE domains SET quicklogin_enabled=TRUE WHERE id=?", d.ID); err != nil {
		t.Fatal(err)
	}
	restricted, quickCSRF, err := a.Store.CreateSession(ctx, admin, d.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	check(requestAPI(a, "GET", path, restricted, "", nil), 403)
	check(requestAPI(a, "POST", path, restricted, quickCSRF, struct{}{}), 403)
	// A full administrator API token can read with DNS scope, but cannot opt a
	// domain into scheduled scans, public lookups or notifications.
	for _, scopes := range []string{`["dns:write"]`, `["dns:read"]`, `["*"]`} {
		token, _ := store.ID()
		id, _ := store.ID()
		if _, err = a.Store.DB.Exec(`INSERT INTO api_tokens(id,user_id,name,token_hash,scopes,created_at,expires_at) VALUES(?,?,'test',?,?,UTC_TIMESTAMP(6),DATE_ADD(UTC_TIMESTAMP(6),INTERVAL 1 HOUR))`, id, admin.ID, cryptobox.Hash(token), scopes); err != nil {
			t.Fatal(err)
		}
		for _, method := range []string{"GET", "POST"} {
			req := httptest.NewRequest(method, path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			a.Router.ServeHTTP(w, req)
			want := 403
			if method == "GET" && scopes != `["dns:write"]` {
				want = 200
			}
			check(w, want)
		}
	}
	check(requestAPI(a, "POST", prefix+"/baselines", adminSession, csrf, SnapshotBaselineInput{SnapshotID: base.ID, Generation: base.Generation}), 409)
	check(requestAPI(a, "POST", prefix+"/baselines", adminSession, csrf, SnapshotBaselineInput{SnapshotID: cluster.ID, Generation: cluster.Generation}), 422)
	check(requestAPI(a, "POST", prefix+"/baselines", adminSession, csrf, SnapshotBaselineInput{SnapshotID: foreign.ID, Generation: foreign.Generation}), 422)
}

func TestHistoryAPIBaselineAndIgnoreAreIndependent(t *testing.T) {
	a := testAPI(t)
	ctx := context.Background()
	_, session, csrf := testUser(t, a, "admin")
	d := historyAPIDomain(t, a)
	prefix := "/api/v1/domains/" + d.ID
	post := func(path string, in any, want int) string {
		t.Helper()
		w := requestAPI(a, "POST", prefix+path, session, csrf, in)
		if w.Code != want {
			t.Fatalf("post %s got %d want %d: %s", path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	timeline := func() SnapshotTimeline {
		t.Helper()
		w := requestAPI(a, "GET", prefix+"/snapshots", session, "", nil)
		var data SnapshotTimeline
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		return data
	}
	policy := SnapshotPolicyInput{Enabled: true, IntervalHours: 6, RetentionDays: 30}
	post("/snapshots/policy", SnapshotPolicyInput{IntervalHours: 0, RetentionDays: 30}, 422)
	post("/snapshots/policy", policy, 200)
	post("/snapshots/policy", policy, 409)
	if current := timeline(); !current.CanManage || !current.CanRestore || !current.Policy.Enabled || current.Policy.NextRunAt == "" || current.Policy.Version != 1 {
		t.Fatal(current)
	}
	original := dnsfixture.Records(1)
	base, err := zoneplan.Save(ctx, a.Store, d, original, "manual")
	if err != nil {
		t.Fatal(err)
	}
	accept := SnapshotBaselineInput{Version: 1, SnapshotID: base.ID, Generation: base.Generation}
	post("/baselines", accept, 200)
	post("/baselines", accept, 409)
	raw := post("/snapshots", struct{}{}, 202)
	post("/snapshots", struct{}{}, 409)
	j, err := a.Store.ClaimJob(ctx, "history-test", time.Minute)
	if err != nil || !strings.Contains(raw, j.ID) {
		t.Fatal(raw, err)
	}
	original[0].Value = "192.0.2.88"
	provider := dnsfixture.New(d.Provider, original)
	runner := automation.Runner{Store: a.Store, DNSFactory: func(string, map[string]string, string, string) (dns.Provider, error) { return provider, nil }}
	result, err := runner.Handlers()[j.Kind](ctx, j)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Store.CompleteJob(ctx, j, "succeeded", result, "", "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	current := timeline()
	if len(current.Alerts) != 1 || current.Alerts[0].Status != "open" || current.Policy.BaselineID != base.ID {
		t.Fatal(current)
	}
	ignore := SnapshotIgnoreInput{AlertID: current.Alerts[0].ID, Until: time.Now().UTC().Add(31 * 24 * time.Hour).Format(time.RFC3339)}
	post("/snapshots/ignore", ignore, 422)
	ignore.Until = time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	post("/snapshots/ignore", ignore, 200)
	if current = timeline(); current.Alerts[0].IgnoreUntil == "" || current.Policy.BaselineID != base.ID || current.Policy.Version != 2 {
		t.Fatal(current)
	}
	ignore.Until = ""
	post("/snapshots/ignore", ignore, 200)
	accept = SnapshotBaselineInput{Version: 2, SnapshotID: current.LatestID, Generation: current.Items[0].Generation}
	post("/baselines", accept, 200)
	post("/snapshots/ignore", ignore, 409)
	if current = timeline(); current.Alerts[0].Status != "accepted" || current.Policy.BaselineID != accept.SnapshotID || current.Policy.Version != 3 {
		t.Fatal(current)
	}
	policy.Enabled = false
	policy.Version = 3
	post("/snapshots/policy", policy, 200)
	if current = timeline(); current.Policy.Enabled || current.Policy.NextRunAt != "" || current.Policy.BaselineID != accept.SnapshotID {
		t.Fatal(current)
	}
	if counts := provider.Counts(); counts.Reads != 2 || counts.Creates+counts.Updates+counts.Deletes != 0 {
		t.Fatalf("unexpected DNS calls %+v", counts)
	}
	var actions int
	if err = a.Store.DB.QueryRow("SELECT COUNT(DISTINCT action) FROM audit_events WHERE domain_id=? AND resource_type='snapshot'", d.ID).Scan(&actions); err != nil || actions != 3 {
		t.Fatal("missing policy, ignore or baseline audit", actions, err)
	}
}

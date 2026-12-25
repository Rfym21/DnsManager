package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan/dnsfixture"
)

type planAPIFixture struct {
	api         *API
	user        store.User
	token, csrf string
	from, to    store.Domain
}

func newPlanAPIFixture(t *testing.T, fromProvider, toProvider *dnsfixture.Provider) planAPIFixture {
	t.Helper()
	api := testAPI(t)
	user, token, csrf := testUser(t, api, "restricted")
	ctx := t.Context()
	register := func(provider string) store.Domain {
		t.Helper()
		account, err := api.Store.SaveAccount(ctx, store.Account{Name: "plan-" + provider, Provider: provider, Config: map[string]string{}}, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := api.Store.DB.Exec("DELETE FROM provider_accounts WHERE id=?", account.ID); err != nil {
				t.Error(err)
			}
		})
		domain, err := api.Store.AddDomain(ctx, store.Domain{AccountID: account.ID, ProviderDomainID: account.ID, Name: "example.test", ASCIIName: "example.test"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			for _, query := range []string{
				"DELETE FROM zone_snapshot_refs WHERE snapshot_id IN (SELECT id FROM zone_snapshots WHERE domain_id=?)",
				"DELETE FROM dns_plans WHERE target_domain_id=?",
				"DELETE FROM zone_snapshots WHERE domain_id=?",
				"DELETE FROM zone_snapshot_payloads WHERE domain_id=?",
				"DELETE FROM audit_events WHERE domain_id=?",
				"DELETE FROM domains WHERE id=?",
			} {
				if _, err := api.Store.DB.Exec(query, domain.ID); err != nil {
					t.Error(err)
				}
			}
		})
		return domain
	}
	from, to := register("cloudflare"), register("dnspod")
	if _, err := api.Store.DB.Exec(`INSERT INTO domain_grants(user_id,domain_id,permissions) VALUES(?,?,'["dns:read"]'),(?,?,'["dns:read","dns:write"]')`, user.ID, from.ID, user.ID, to.ID); err != nil {
		t.Fatal(err)
	}
	api.DNSFactory = func(provider string, _ map[string]string, remote, name string) (dns.Provider, error) {
		if provider == from.Provider && remote == from.ProviderDomainID && name == from.ASCIIName {
			return fromProvider, nil
		}
		if provider == to.Provider && remote == to.ProviderDomainID && name == to.ASCIIName {
			return toProvider, nil
		}
		return nil, store.ErrForbidden
	}
	target := to.AccountID + "/" + to.ID
	t.Setenv("DNS_PLAN_CREATE_ALLOW", from.AccountID+"/"+from.ID+">"+target)
	t.Setenv("DNS_PLAN_CHANGE_ALLOW", target+">"+target)
	t.Setenv("DNS_BATCH_ITEMS", "1")
	return planAPIFixture{api, user, token, csrf, from, to}
}

func TestDNSPlanRESTLargePreview(t *testing.T) {
	ctx := t.Context()
	const count = 10001
	records := dnsfixture.Records(count)
	source := dnsfixture.New("cloudflare", records)
	target := dnsfixture.New("dnspod", nil)
	f := newPlanAPIFixture(t, source, target)
	const route = "/api/v1/dns-plans"
	q := automation.DNSPlanRequest{SourceDomainID: f.from.ID, TargetDomainID: f.to.ID}
	var samples []time.Duration
	accepted := make(map[string]string)
	for range 20 {
		start := time.Now()
		w := requestAPI(f.api, "POST", route, f.token, f.csrf, q)
		samples = append(samples, time.Since(start))
		var a automation.DNSPlanAccepted
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &a) != nil || a.JobID == "" || a.PlanID == "" || accepted[a.JobID] != "" {
			t.Fatal("expected a distinct queued job", w.Code)
		}
		accepted[a.JobID] = a.PlanID
	}
	slices.Sort(samples)
	t.Logf("20 preview enqueues via HTTP: median=%s p95=%s", (samples[9]+samples[10])/2, samples[18])
	if source.Counts() != (dnsfixture.Counts{}) || target.Counts() != (dnsfixture.Counts{}) {
		t.Fatal("enqueue contacted a provider")
	}
	s := f.api.Store
	j, err := s.ClaimJob(ctx, "large-plan", time.Minute)
	if err != nil || j.ResourceID == "" || accepted[j.ID] != j.ResourceID {
		t.Fatal("claim", err)
	}
	r := automation.Runner{Store: s, DNSFactory: f.api.DNSFactory}
	result, err := r.Handlers()[j.Kind](ctx, j)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.CompleteJob(ctx, j, "succeeded", result, "", "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	path := route + "/" + j.ResourceID
	w := requestAPI(f.api, "GET", path+"?kind=add&page_size=100&page=101", f.token, f.csrf, nil)
	var last automation.DNSPlanPage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &last) != nil || last.Pagination["total"] != count || len(last.Items) != 1 || last.Items[0].Name != "host-10000.example.test" {
		t.Fatal("unexpected final page", w.Code, last.Pagination, len(last.Items))
	}
	keys := make([]string, count)
	for index, record := range records {
		keys[index], err = zoneplan.GroupKey(record, f.from.ASCIIName, f.from.Provider)
		if err != nil {
			t.Fatal(err)
		}
	}
	if keys[count-1] != last.Items[0].Key || last.Items[0].Action != "create" {
		t.Fatal("last selection is not the final actionable group")
	}
	for _, size := range []int{9999, 10000, 10001} {
		apply := automation.DNSPlanApply{Version: last.Plan.Version, Confirm: true, IdempotencyKey: j.ResourceID, Keys: keys[:size]}
		response := requestAPI(f.api, "POST", path+"/apply", f.token, f.csrf, apply)
		if size <= 10000 {
			review := readBatchChallenge(t, response)
			if len(review.Domains) != 1 || review.Domains[0].ID != f.to.ID || len(review.Domains[0].Groups) != size {
				t.Fatalf("expected risk review of all %d groups", size)
			}
		} else {
			var problem struct{ Code string }
			if response.Code != 422 || json.Unmarshal(response.Body.Bytes(), &problem) != nil || problem.Code != "invalid_selection" {
				t.Fatal("oversized selection not rejected", response.Code, problem.Code)
			}
		}
		assertBatchCount(t, legacyFixture{a: f.api, domain: f.to}, 20, 0)
	}
	for _, c := range []dnsfixture.Counts{source.Counts(), target.Counts()} {
		if c.Reads == 0 || c.Creates+c.Updates+c.Deletes+c.Retries != 0 {
			t.Fatal(c)
		}
	}
}

func TestDNSPlanRESTLifecycle(t *testing.T) {
	fromProvider, toProvider := dnsfixture.Pair()
	f := newPlanAPIFixture(t, fromProvider, toProvider)
	ctx := t.Context()
	api, user, token, csrf, from, to := f.api, f.user, f.token, f.csrf, f.from, f.to
	const plans = "/api/v1/dns-plans"
	request := func(method, path string, body any, status int, result any) *httptest.ResponseRecorder {
		t.Helper()
		response := requestAPI(api, method, plans+path, token, csrf, body)
		if response.Code != status || strings.Contains(response.Body.String(), `"keep"`) {
			t.Fatalf("%s %s expected %d and redacted response, got %d: %s", method, path, status, response.Code, response.Body.String())
		}
		if result != nil {
			if err := json.Unmarshal(response.Body.Bytes(), result); err != nil {
				t.Fatal(err)
			}
		}
		return response
	}
	reject := func(path string, body any, status int, code string) {
		t.Helper()
		var problem struct{ Code string }
		request("POST", path, body, status, &problem)
		if problem.Code != code {
			t.Fatalf("%s got %s, want %s", path, problem.Code, code)
		}
	}
	submit := func(path string, body any) automation.DNSPlanAccepted {
		t.Helper()
		var accepted automation.DNSPlanAccepted
		request("POST", path, body, 202, &accepted)
		if accepted.JobID == "" || accepted.PlanID == "" {
			t.Fatal("missing plan or job ID", accepted)
		}
		return accepted
	}
	runner := automation.Runner{Store: api.Store, DNSFactory: api.DNSFactory}
	execute := func(accepted automation.DNSPlanAccepted) {
		t.Helper()
		job, err := api.Store.ClaimJob(ctx, "dns-plan-http", time.Minute)
		if err != nil || job.ID != accepted.JobID || job.ResourceID != accepted.PlanID {
			t.Fatal("claim", job.ID, accepted, err)
		}
		result, err := runner.Handlers()[job.Kind](ctx, job)
		if err != nil {
			t.Fatal(err)
		}
		if err := api.Store.CompleteJob(ctx, job, "succeeded", result, "", "", time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	page := func(path string) automation.DNSPlanPage {
		t.Helper()
		var result automation.DNSPlanPage
		request("GET", path, nil, 200, &result)
		return result
	}
	checkList := func(query string, total int, id string) {
		t.Helper()
		var list automation.DNSPlanList
		request("GET", query, nil, 200, &list)
		if count, ok := list.Pagination["total"]; !ok || count != total {
			t.Fatalf("%s want total %d, got %v", query, total, list.Pagination)
		}
		if id == "" && len(list.Items) != 0 || id != "" && (len(list.Items) != 1 || list.Items[0].ID != id) {
			t.Fatalf("%s want total %d, plan %q, got %+v", query, total, id, list)
		}
	}
	input := automation.DNSPlanRequest{SourceDomainID: from.ID, TargetDomainID: to.ID}
	preview := submit("", input)
	path := "/" + preview.PlanID
	if pending := page(path); pending.Plan.Status != "collecting" || pending.Plan.CanApply || len(pending.Items) != 0 {
		t.Fatal("unexpected pending plan", pending)
	}
	execute(preview)
	for _, invalid := range []string{"?page=0", "?page_size=101", path + "?page=abc", path + "?page_size=-1", path + "?kind=other"} {
		request("GET", invalid, nil, 422, nil)
	}
	redacted := page(path + "?kind=target_only")
	if redacted.Pagination["total"] != 1 || len(redacted.Items) != 1 || len(redacted.Items[0].Target) != 1 {
		t.Fatal("unexpected target-only groups", redacted)
	}
	if row := redacted.Items[0].Target[0]; row.Type != "TXT" || row.Value != "[已隐藏]" || len(row.Values) != 0 || row.ID != "" || row.Version != "" || len(row.Metadata) != 0 {
		t.Fatal("TXT data not redacted")
	}
	first := page(path + "?kind=add&page_size=1")
	second := page(path + "?kind=add&page_size=1&page=2")
	for _, result := range []automation.DNSPlanPage{first, second} {
		if result.Plan.Status != "ready" || result.Plan.Version == "" || !result.Plan.CanApply || result.Plan.CanUpdate || result.Pagination["total"] != 2 || len(result.Items) != 1 || result.Items[0].Action != "create" {
			t.Fatal("unexpected create group", result)
		}
	}
	apply := automation.DNSPlanApply{Version: first.Plan.Version, Confirm: true, IdempotencyKey: preview.PlanID, Keys: []string{first.Items[0].Key, second.Items[0].Key}}
	if apply.Keys[0] == apply.Keys[1] {
		t.Fatal("duplicate group across pages")
	}
	challenge := readBatchChallenge(t, request("POST", path+"/apply", apply, 422, nil))
	if len(challenge.Domains) != 1 || challenge.Domains[0].ID != to.ID || len(challenge.Domains[0].Groups) != 2 {
		t.Fatal("incomplete review", challenge.Domains)
	}
	apply.RiskConfirmation = challenge.Confirmation
	changed := apply
	changed.Keys = apply.Keys[:1]
	reject(path+"/apply", changed, 409, "batch_changed")
	fixture := legacyFixture{a: api, domain: to}
	assertBatchCount(t, fixture, 1, 0)
	// Force the last intent insert to fail after risk confirmation and enqueue.
	// The same confirmation must still be usable once the conflict is removed.
	key := apply.Keys[1]
	if _, err := api.Store.DB.Exec("INSERT INTO dns_plan_items(plan_id,group_key,state,data_ciphertext,updated_at) VALUES(?,?,'pending','fixture',UTC_TIMESTAMP(6))", preview.PlanID, key); err != nil {
		t.Fatal(err)
	}
	reject(path+"/apply", apply, 500, "internal_error")
	assertBatchCount(t, fixture, 1, 0)
	var confirmed int
	if err := api.Store.DB.QueryRow("SELECT COUNT(*) FROM audit_events WHERE actor_id=? AND action IN ('dns.batch.confirm','dns_plan.apply')", user.ID).Scan(&confirmed); err != nil || confirmed != 0 {
		t.Fatal("failed enqueue retained a confirmation", confirmed, err)
	}
	if _, err := api.Store.DB.Exec("DELETE FROM dns_plan_items WHERE plan_id=? AND group_key=?", preview.PlanID, key); err != nil {
		t.Fatal(err)
	}
	accepted := submit(path+"/apply", apply)
	apply.RiskConfirmation = ""
	if replay := submit(path+"/apply", apply); replay != accepted || accepted.PlanID != preview.PlanID {
		t.Fatal("replay changed job", accepted, replay)
	}
	reject(path+"/apply", changed, 409, "plan_claimed")
	assertBatchCount(t, fixture, 2, 1)
	if err := api.Store.DB.QueryRow("SELECT COUNT(*) FROM audit_events WHERE actor_id=? AND action IN ('dns.batch.confirm','dns_plan.apply')", user.ID).Scan(&confirmed); err != nil || confirmed != 2 {
		t.Fatal("expected one confirmation and one apply audit", confirmed, err)
	}
	execute(accepted)
	if current := page(path); !current.Plan.CanReverse || current.Plan.ApplyJobID != accepted.JobID || current.Plan.JobState != "succeeded" {
		t.Fatal("unexpected applied plan", current.Plan)
	}
	reverse := submit(path+"/reverse", struct{}{})
	execute(reverse)
	restore := page("/" + reverse.PlanID)
	if restore.Plan.Mode != "reverse" || restore.Plan.ParentID != preview.PlanID || restore.Plan.SourceSnapshotID != first.Plan.TargetSnapshotID || !restore.Plan.CanUpdate {
		t.Fatal("unexpected reverse plan", restore.Plan)
	}
	deletions := automation.DNSPlanApply{Version: restore.Plan.Version, Confirm: true, IdempotencyKey: reverse.PlanID}
	for _, item := range restore.Items {
		if item.Action == "delete" {
			deletions.Keys = append(deletions.Keys, item.Key)
		}
	}
	if len(deletions.Keys) != 2 {
		t.Fatal("expected both owned groups", deletions.Keys)
	}
	reversePath := "/" + reverse.PlanID + "/apply"
	reject(reversePath, deletions, 422, "confirmation_required")
	deletions.ConfirmRisk = true
	review := readBatchChallenge(t, request("POST", reversePath, deletions, 422, nil))
	if toProvider.Counts().Deletes != 0 {
		t.Fatal("target modified before confirming the reverse plan")
	}
	deletions.RiskConfirmation = review.Confirmation
	execute(submit(reversePath, deletions))
	if row, err := toProvider.GetRecord(ctx, "3"); err != nil || row.Name != "legacy" || row.Value != "keep" {
		t.Fatal("pre-existing TXT record changed", err)
	}
	checkList("?page=1&page_size=1", 2, reverse.PlanID)
	checkList("?page=2&page_size=1", 2, preview.PlanID)
	checkList("?page=3&page_size=1", 2, "")
	if _, err := api.Store.DB.Exec("DELETE FROM domain_grants WHERE domain_id=? AND user_id=?", from.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	checkList("", 1, reverse.PlanID)
	request("GET", path, nil, 403, nil)
	request("POST", "", input, 403, nil)
	request("POST", path+"/apply", apply, 403, nil)
	request("POST", path+"/reverse", struct{}{}, 403, nil)
	if _, err := api.Store.DB.Exec("DELETE FROM domain_grants WHERE domain_id=? AND user_id=?", to.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	checkList("", 0, "")
	request("GET", "/"+reverse.PlanID, nil, 403, nil)
	reject(reversePath, deletions, 403, "forbidden")
	if source, dest := fromProvider.Counts(), toProvider.Counts(); source.Creates+source.Updates+source.Deletes != 0 || dest.Creates != 2 || dest.Updates != 0 || dest.Deletes != 2 {
		t.Fatalf("unexpected mutations: source=%+v target=%+v", source, dest)
	}
}

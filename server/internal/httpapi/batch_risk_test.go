package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func riskRows(count int) []dns.Record {
	rows := make([]dns.Record, count)
	for i := range rows {
		rows[i] = dns.Record{ID: fmt.Sprint(i), Name: fmt.Sprintf("node%d", i), Type: "A", Value: "192.0.2.1", Line: "default", TTL: 300, Enabled: true}
	}
	return rows
}
func riskFixture(t *testing.T, rows []dns.Record) (legacyFixture, string, string) {
	t.Helper()
	f := newLegacyFixture(t)
	_, cookie, csrf := testUser(t, f.a, "admin")
	p := &changeNameFixture{legacyDNSFixture: f.provider, records: rows}
	f.a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return p, nil }
	return f, cookie, csrf
}
func assertBatchCount(t *testing.T, f legacyFixture, jobs, reservations int) {
	t.Helper()
	for table, want := range map[string]int{"jobs": jobs, "dns_batch_reservations": reservations} {
		var count int
		if err := f.a.Store.DB.QueryRow("SELECT COUNT(*) FROM "+table+" WHERE domain_id=?", f.domain.ID).Scan(&count); err != nil || count != want {
			t.Fatalf("%s count=%d, want=%d (%v)", table, count, want, err)
		}
	}
}
func readBatchChallenge(t *testing.T, w *httptest.ResponseRecorder) batchRiskReview {
	t.Helper()
	var challenge BatchRiskChallenge
	if w.Code != 422 || json.Unmarshal(w.Body.Bytes(), &challenge) != nil || challenge.Code != "batch_risk_confirmation_required" || challenge.Risk.Confirmation == "" || len(challenge.Risk.Domains) == 0 || len(challenge.Risk.Domains[0].Reasons) == 0 || !challenge.Risk.ExpiresAt.After(time.Now()) {
		t.Fatalf("expected a reviewable rejection, got %d %s", w.Code, w.Body.String())
	}
	return challenge.Risk
}
func TestBatchRiskBoundaryAndGroupIdentity(t *testing.T) {
	rows := riskRows(10)
	// The same RRset in a second spelling must neither double its influence nor inflate the denominator.
	for i := 10; i < 16; i++ {
		row := rows[0]
		row.Name = "NODE0.EXAMPLE.TEST."
		row.ID = fmt.Sprint(i)
		row.Line = "0"
		rows = append(rows, row)
	}
	for _, operation := range []string{"update", "delete"} {
		for _, n := range []int{3, 4} {
			target := batchRiskTarget{Domain: store.Domain{ASCIIName: "example.test", Provider: "cloudflare"}, Snapshot: rows}
			for i := range n {
				target.Changes = append(target.Changes, batchRiskChange{Operation: operation, Before: &rows[i]})
			}
			target.Changes = append(target.Changes, batchRiskChange{Operation: operation, Before: &rows[10]})
			_, review, _, err := assessBatch(target, newBatchImpact(), batchRiskLimits{Percent: 30, Deletes: 20, Items: 100}, n)
			if err != nil || len(review.Groups) != n || (len(review.Reasons) > 0) != (n > 3) {
				t.Fatalf("%s %d/10: %+v %v", operation, n, review, err)
			}
		}
	}
	for _, r := range []dns.Record{{Name: "@", Type: "A"}, {Name: "eXamPle.TesT.", Type: "A"}, {Name: "mail", Type: "mx"}, {Name: "sub", Type: "NS"}, {Name: "sub", Type: "DS"}, {Name: "_acme-challenge", Type: "TXT"}, {Name: "a", Values: []string{"google-site-verification=private-data"}, Type: "TXT"}} {
		if criticalRecord(r, "example.test") == "" {
			t.Errorf("unprotected %s %s", r.Type, r.Name)
		}
	}
}
func TestBatchRiskSplitAcrossIdentitiesAndEntrypoints(t *testing.T) {
	rows := riskRows(10)
	f, cookie, csrf := riskFixture(t, rows)
	submit := func(records []dns.Record) *httptest.ResponseRecorder {
		return requestAPI(f.a, "POST", "/api/v1/record-batches", cookie, csrf, map[string]any{"domain_ids": []string{f.domain.ID}, "operation": "delete", "records": records})
	}
	if w := submit(rows[:3]); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	assertBatchCount(t, f, 1, 1)
	// A job that is still queued has to count even beyond the rolling interval.
	if _, err := f.a.Store.DB.Exec("UPDATE dns_batch_reservations SET expires_at=? WHERE domain_id=?", time.Now().UTC().Add(-time.Hour), f.domain.ID); err != nil {
		t.Fatal(err)
	}
	risk := readBatchChallenge(t, submit(rows[3:4]))
	if len(risk.Domains[0].Groups) != 1 || !strings.Contains(risk.Domains[0].Reasons[0], "30%") {
		t.Fatal(risk.Domains)
	}
	call := mcpProtocolClient(t, f.a)
	args := map[string]any{"action": "batch", "domain_id": f.domain.ID, "batch_action": "delete", "records": []map[string]any{{"RecordId": "3"}}, "risk_confirmation": risk.Confirmation}
	result := requireMCPResult(t, call("record_manage", args), true)
	if result["code"] != "batch_risk_confirmation_required" {
		t.Fatal(result)
	}
	form := url.Values{"action": {"delete"}, "recordinfo": {`[{"RecordId":"3"}]`}, "risk_confirmation": {risk.Confirmation}}
	legacy := legacyRequest(f.a, "/api/record/batch/21", "1", form)
	var rejected struct {
		Code int
		Risk batchRiskReview `json:"batch_risk"`
	}
	if legacy.Code != 200 || json.Unmarshal(legacy.Body.Bytes(), &rejected) != nil || rejected.Code != -1 || rejected.Risk.Confirmation == "" || f.provider.writes != 0 {
		t.Fatal(legacy.Body.String(), f.provider.writes)
	}
	assertBatchCount(t, f, 1, 1)
	form.Set("risk_confirmation", rejected.Risk.Confirmation)
	accepted := legacyRequest(f.a, "/api/record/batch/21", "1", form)
	if !strings.Contains(accepted.Body.String(), `"code":0`) || f.provider.writes != 1 {
		t.Fatal(accepted.Body.String())
	}
	assertBatchCount(t, f, 1, 2)
	// Prior approval became stale following the legacy operation.
	args["risk_confirmation"] = result["batch_risk"].(map[string]any)["confirmation"]
	challenged := requireMCPResult(t, call("record_manage", args), true)
	args["risk_confirmation"] = challenged["batch_risk"].(map[string]any)["confirmation"]
	approved := requireMCPResult(t, call("record_manage", args), false)
	if approved["job"] == nil {
		t.Fatal(approved)
	}
	assertBatchCount(t, f, 2, 3)
}
func TestBatchRiskCriticalMXBindingsAndIdempotency(t *testing.T) {
	rows := riskRows(2)
	rows[0].Name = "mail"
	rows[0].Type = "MX"
	rows[0].Value = "not-for-review.example.test"
	f, cookie, csrf := riskFixture(t, rows)
	_, other, otherCSRF := testUser(t, f.a, "admin")
	input := map[string]any{"domain_ids": []string{f.domain.ID}, "operation": "delete", "records": []dns.Record{{ID: "0", Name: "safe", Type: "A"}}}
	submit := func(session, token, key string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(input)
		req := httptest.NewRequest("POST", "/api/v1/record-batches", bytes.NewReader(raw))
		req.AddCookie(&http.Cookie{Name: "dnsmgr_session", Value: session})
		req.Header.Set("X-CSRF-Token", token)
		req.Header.Set("Origin", "http://localhost")
		req.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		f.a.Router.ServeHTTP(w, req)
		return w
	}
	first := submit(cookie, csrf, "first")
	risk := readBatchChallenge(t, first)
	if strings.Contains(first.Body.String(), rows[0].Value) || risk.Domains[0].Groups[0].Type != "MX" {
		t.Fatal(first.Body.String())
	}
	input["risk_confirmation"] = risk.Confirmation
	readBatchChallenge(t, submit(other, otherCSRF, "first"))
	readBatchChallenge(t, submit(cookie, csrf, "second"))
	rows[1].Value = "192.0.2.2"
	readBatchChallenge(t, submit(cookie, csrf, "first"))
	rows[1].Value = "192.0.2.1"
	input["operation"] = "disable"
	readBatchChallenge(t, submit(cookie, csrf, "first"))
	input["operation"] = "delete"
	assertBatchCount(t, f, 0, 0)
	for range 2 {
		w := submit(cookie, csrf, "first")
		if w.Code != 202 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	input["operation"] = "enable"
	if w := submit(cookie, csrf, "first"); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	assertBatchCount(t, f, 1, 1)
	var id string
	if err := f.a.Store.DB.QueryRow("SELECT id FROM jobs WHERE domain_id=?", f.domain.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	job, err := f.a.Store.Job(t.Context(), id)
	var payload queuedRecordBatch
	if err != nil || json.Unmarshal(job.Payload, &payload) != nil || payload.Records[0].Version != dns.RecordVersion(rows[0]) || strings.Contains(string(job.Payload), risk.Confirmation) {
		t.Fatal("missing version or approval persisted", err)
	}
}
func TestBatchRiskAbsoluteAndIncomplete(t *testing.T) {
	rows := riskRows(3)
	f, cookie, csrf := riskFixture(t, rows)
	t.Setenv("DNS_BATCH_DELETES", "2")
	payload := map[string]any{"domain_ids": []string{f.domain.ID}, "operation": "delete", "records": rows}
	submit := func() *httptest.ResponseRecorder {
		return requestAPI(f.a, "POST", "/api/v1/record-batches", cookie, csrf, payload)
	}
	risk := readBatchChallenge(t, submit())
	if !strings.Contains(risk.Domains[0].Reasons[0], "删除超过 2 项") {
		t.Fatal(risk.Domains)
	}
	rows[2].ID = rows[1].ID
	payload["records"] = rows[:1]
	if w := submit(); w.Code != 422 || !strings.Contains(w.Body.String(), "risk_unavailable") {
		t.Fatal(w.Code, w.Body.String())
	}
	assertBatchCount(t, f, 0, 0)
}

func TestBatchRiskShrinkingZoneAndSharedTTL(t *testing.T) {
	rows := riskRows(10)
	initial := batchRiskTarget{Domain: store.Domain{ASCIIName: "example.test", Provider: "cloudflare"}, Snapshot: rows}
	for i := range 3 {
		initial.Changes = append(initial.Changes, batchRiskChange{Operation: "delete", Before: &rows[i]})
	}
	limits := batchRiskLimits{Percent: 30, Deletes: 20, Items: 100}
	prior, review, _, err := assessBatch(initial, newBatchImpact(), limits, 3)
	if err != nil || len(review.Reasons) > 0 {
		t.Fatal(review.Reasons, err)
	}
	target := batchRiskTarget{Domain: initial.Domain, Snapshot: rows[3:], Changes: []batchRiskChange{{Operation: "delete", Before: &rows[3]}}, Restricted: true}
	_, review, _, err = assessBatch(target, prior, limits, 1)
	if err != nil || len(review.Reasons) == 0 || strings.Contains(review.Reasons[0], "组") {
		t.Fatal("split deletes bypassed threshold or revealed hidden group count", review.Reasons, err)
	}
	target.Changes[0].Operation = "zone_ttl"
	_, review, _, err = assessBatch(target, newBatchImpact(), limits, 1)
	if err != nil || len(review.Reasons) == 0 || !strings.Contains(review.Reasons[0], "TTL") {
		t.Fatal(review.Reasons, err)
	}
}

func TestBatchRiskParallelSubmissions(t *testing.T) {
	rows := riskRows(10)
	f, cookie, csrf := riskFixture(t, rows)
	submit := func(i int) *httptest.ResponseRecorder {
		return requestAPI(f.a, "POST", "/api/v1/record-batches", cookie, csrf, map[string]any{"domain_ids": []string{f.domain.ID}, "operation": "disable", "records": rows[i : i+2]})
	}
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, 2)
	for _, index := range []int{0, 2} {
		go func() { <-start; results <- submit(index) }()
	}
	close(start)
	var accepted int
	for range 2 {
		w := <-results
		switch w.Code {
		case 202:
			accepted++
		case 409:
			if !strings.Contains(w.Body.String(), "resource_busy") {
				t.Fatal(w.Body.String())
			}
		case 422:
			readBatchChallenge(t, w)
		default:
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if accepted != 1 {
		t.Fatalf("%d parallel requests accepted", accepted)
	}
	assertBatchCount(t, f, 1, 1)
	readBatchChallenge(t, submit(4))
}

func TestBatchRiskMCPArrayDirectCalls(t *testing.T) {
	rows := riskRows(2)
	rows[0].Type = "MX"
	rows[0].Value = "mail.example.test"
	f, cookie, csrf := riskFixture(t, rows)
	token := requestAPI(f.a, "POST", "/api/v1/tokens", cookie, csrf, map[string]any{"name": "risk-test", "scopes": []string{"dns:write", "dns:read"}, "days": 1})
	var auth struct{ Token string }
	if token.Code != 201 || json.Unmarshal(token.Body.Bytes(), &auth) != nil || auth.Token == "" {
		t.Fatal(token.Code)
	}
	invoke := func(confirmation string) map[string]any {
		args := map[string]any{"action": "delete", "domain_id": f.domain.ID, "record_id": "0"}
		if confirmation != "" {
			args["risk_confirmation"] = confirmation
		}
		data, _ := json.Marshal([]any{map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "record_manage", "arguments": args}}, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"}})
		req := httptest.NewRequest("POST", "/mcp", bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+auth.Token)
		w := httptest.NewRecorder()
		f.a.Router.ServeHTTP(w, req)
		var replies []mcpProtocolResponse
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &replies) != nil || len(replies) != 2 {
			t.Fatal(w.Code, w.Body.String())
		}
		return requireMCPResult(t, replies[0], confirmation == "")
	}
	review := invoke("")
	if review["code"] != "batch_risk_confirmation_required" || f.provider.writes != 0 {
		t.Fatal(review, f.provider.writes)
	}
	confirmed := invoke(review["batch_risk"].(map[string]any)["confirmation"].(string))
	if confirmed["ok"] != true || f.provider.writes != 1 {
		t.Fatal(confirmed, f.provider.writes)
	}
	assertBatchCount(t, f, 0, 1)
}

func TestBatchRiskMCPWeightsPreflight(t *testing.T) {
	f := newLegacyFixture(t)
	p := &mcpWeightFixture{legacyDNSFixture: f.provider}
	f.a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return p, nil }
	t.Setenv("DNS_BATCH_ITEMS", "1")
	call := mcpProtocolClient(t, f.a)
	args := map[string]any{"action": "weight_update", "domain_id": f.domain.ID, "subdomain": "www", "type": "A", "line": "default", "status": "1", "weights": map[string]any{"a": 25, "b": 75}}
	review := requireMCPResult(t, call("record_manage", args), true)
	if review["code"] != "batch_risk_confirmation_required" || len(p.calls) != 0 {
		t.Fatal(review, p.calls)
	}
	args["risk_confirmation"] = review["batch_risk"].(map[string]any)["confirmation"]
	args["weights"] = map[string]any{"a": 50, "b": 50}
	rejected := requireMCPResult(t, call("record_manage", args), true)
	if rejected["code"] != "batch_risk_confirmation_required" || len(p.calls) != 0 {
		t.Fatal(rejected, p.calls)
	}
	args["weights"] = map[string]any{"a": 25, "b": 75}
	requireMCPResult(t, call("record_manage", args), false)
	if len(p.calls) != 3 {
		t.Fatal(p.calls)
	}
}

func TestBatchRiskDelegatedPrivacyAndStatus(t *testing.T) {
	f := newDelegatedFixture(t)
	t.Setenv("DNS_BATCH_ITEMS", "1")
	submit := func(op string, records []dns.Record, confirmation string, want int) *httptest.ResponseRecorder {
		return f.call(t, "POST", "/api/v1/record-batches", map[string]any{"domain_ids": []string{f.domain.ID}, "operation": op, "records": records, "risk_confirmation": confirmation}, want)
	}
	denied := dns.Record{ID: "allowed", Type: "A", Name: "dev", Value: "192.0.2.9", Enabled: false, TTL: 60}
	submit("update", []dns.Record{denied}, "", 403)
	denied.Enabled = true
	denied.ID = "hidden"
	submit("update", []dns.Record{denied}, "", 403)
	denied.ID = "allowed"
	denied.Name = "notdev"
	submit("update", []dns.Record{denied}, "", 403)
	submit("delete", []dns.Record{{ID: "hidden", Name: "dev", Type: "A"}}, "", 403)
	visible := f.providerView.records[1]
	visible.Metadata = nil
	selected := []dns.Record{{ID: "allowed", Version: dns.RecordVersion(visible)}, {ID: "child"}}
	w := submit("delete", selected, "", 422)
	requireRecordPrivacy(t, w.Body.String())
	challenge := readBatchChallenge(t, w)
	assertBatchCount(t, f.legacyFixture, 0, 0)
	f.save(t, []store.RecordGrantRule{{Name: "dev", Subtree: true, Types: []string{"A"}, Actions: []string{"read", "delete"}}}, false)
	changed := readBatchChallenge(t, submit("delete", selected, challenge.Confirmation, 422))
	submit("delete", selected, changed.Confirmation, 202)
	assertBatchCount(t, f.legacyFixture, 1, 1)
}

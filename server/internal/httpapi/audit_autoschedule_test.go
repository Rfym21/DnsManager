package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

// Keep all state local. Exercise the real object API, Runner handlers and
// Cloudflare encoder against one loopback server, with one SQLite file per case.
type auditScheduleFixture struct {
	api                        *API
	runner                     *automation.Runner
	cookie, csrf, domain, base string
	mu                         sync.Mutex
	records                    []map[string]any
	writes                     []string
}

func newAuditSchedule(t *testing.T, proxied bool) *auditScheduleFixture {
	t.Helper()
	t.Setenv("TEST_DATABASE_DSN", "")
	t.Setenv("TEST_DATABASE_DSN_FILE", "")
	a := testAPI(t)
	_, cookie, csrf := testUser(t, a, "admin")
	f := &auditScheduleFixture{api: a, cookie: cookie, csrf: csrf}
	ctx := t.Context()
	account, err := a.Store.SaveAccount(ctx, store.Account{Name: "fixture", Provider: "cloudflare", Config: map[string]string{"api_token": "fixture"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	dom, err := a.Store.AddDomain(ctx, store.Domain{AccountID: account.ID, ProviderDomainID: "zone", Name: "site.invalid", ASCIIName: "site.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	f.domain = dom.ID
	ttl := 300
	if proxied {
		ttl = 1
	}
	f.records = []map[string]any{{"name": "www.site.invalid", "id": "r1", "type": "A", "ttl": ttl, "proxied": proxied, "content": "192.0.2.1"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		var result any
		switch r.Method + " " + r.URL.Path {
		case "GET /health":
			w.WriteHeader(503)
			return
		case "GET /healthy":
			w.WriteHeader(200)
			return
		case "GET /ips":
			fmt.Fprint(w, `["192.0.2.2"]`)
			return
		case "GET /zones/zone/dns_records/r1":
			result = f.records[0]
		case "GET /zones/zone/dns_records/r2":
			result = f.records[1]
		case "GET /zones/zone/dns_records":
			result = f.records
		case "PATCH /zones/zone/dns_records/r1", "PATCH /zones/zone/dns_records/r2", "POST /zones/zone/dns_records":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			f.writes = append(f.writes, fmt.Sprintf("%s %s proxied=%v", r.Method, body["content"], body["proxied"]))
			if r.Method == "PATCH" {
				index := 0
				if r.URL.Path == "/zones/zone/dns_records/r2" {
					index = 1
				}
				body["id"] = f.records[index]["id"]
				f.records[index] = body
			} else {
				for _, record := range f.records {
					if record["content"] == body["content"] {
						fmt.Fprint(w, `{"success":false,"errors":[{"code":81058,"message":"duplicate fixture"}]}`)
						return
					}
				}
				body["id"] = fmt.Sprintf("r%d", len(f.records)+1)
				f.records = append(f.records, body)
			}
			result = body
		default:
			t.Errorf("unexpected local request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result, "result_info": map[string]int{"total_count": len(f.records)}}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	f.base = srv.URL
	a.DNSFactory = func(kind string, cfg map[string]string, zoneID, zoneName string) (dns.Provider, error) {
		return dns.NewWithOptions(kind, cfg, zoneID, zoneName, dns.FactoryOptions{Client: srv.Client(), Endpoint: srv.URL})
	}
	f.runner = &automation.Runner{Store: a.Store, DNSFactory: a.DNSFactory}
	return f
}

func (f *auditScheduleFixture) addRecord(name string, proxied bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, map[string]any{"name": name, "id": "r2", "type": "A", "ttl": 300, "proxied": proxied, "content": "192.0.2.3"})
}

func (f *auditScheduleFixture) save(t *testing.T, kind string, old store.Object, data map[string]any) store.Object {
	t.Helper()
	method, path := "POST", "/api/v1/objects/"+kind
	if old.ID != "" {
		method = "PATCH"
		path += "/" + old.ID
	}
	w := requestAPI(f.api, method, path, f.cookie, f.csrf, map[string]any{"name": "audit", "domain_id": f.domain, "active": true, "version": old.Version, "data": data})
	var obj store.Object
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &obj) != nil || obj.ID == "" {
		t.Fatalf("save %d: %s", w.Code, w.Body.String())
	}
	return obj
}

func (f *auditScheduleFixture) run(t *testing.T, obj store.Object) store.Object {
	t.Helper()
	ctx := t.Context()
	w := requestAPI(f.api, "POST", "/api/v1/objects/"+obj.Kind+"/"+obj.ID+"/actions/execute", f.cookie, f.csrf, map[string]any{})
	if w.Code != 202 {
		t.Fatalf("enqueue %d: %s", w.Code, w.Body.String())
	}
	j, err := f.api.Store.ClaimJob(ctx, "audit", time.Minute)
	if err != nil || j.ResourceID != obj.ID {
		t.Fatalf("claim %s: %v", j.ResourceID, err)
	}
	result, err := f.runner.Handlers()[j.Kind](ctx, j)
	if err != nil {
		f.mu.Lock()
		defer f.mu.Unlock()
		t.Fatalf("handler: %v, writes=%q", err, f.writes)
	}
	if err := f.api.Store.CompleteJob(ctx, j, "succeeded", result, "", "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	next, err := f.api.Store.Object(ctx, obj.ID)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func (f *auditScheduleFixture) check(t *testing.T, expected ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	t.Logf("writes=%q records=%v", f.writes, f.records)
	if !slices.Equal(f.writes, expected) {
		t.Errorf("got %q, want %q", f.writes, expected)
	}
}

func TestAuditScheduleCloudflareProxy(t *testing.T) {
	for _, tc := range []struct {
		name, mode, line string
		initial, want    bool
	}{
		{"keep", "keep", "", true, true},
		{"off", "off", "", true, false},
		{"on", "on", "0", false, true},
		{"keep_stale_line", "keep", "1", false, false},
		{"legacy_off", "", "1", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuditSchedule(t, tc.initial)
			o := f.save(t, "schedules", store.Object{}, map[string]any{
				"record_id": "r1", "operation": "update", "proxy_mode": tc.mode,
				"record":   map[string]any{"value": "192.0.2.2", "line": tc.line, "proxied": false},
				"schedule": map[string]any{"mode": "daily", "timezone": "UTC", "time": "12:00", "missed_policy": "skip"},
			})
			f.run(t, o)
			f.check(t, fmt.Sprintf("PATCH 192.0.2.2 proxied=%v", tc.want))
		})
	}
}

func TestAuditScheduleOptimization(t *testing.T) {
	for _, line := range []string{"0", "default", ""} {
		t.Run(line, func(t *testing.T) {
			f := newAuditSchedule(t, false)
			f.addRecord("www.site.invalid", true)
			o := f.save(t, "optimizations", store.Object{}, map[string]any{
				"record_names": []string{"www"}, "source_provider": "custom", "source_url": f.base + "/ips",
				"ip_type": "ipv4", "line": line, "ttl": 300, "record_count": 1, "interval_seconds": 3600,
			})
			o = f.run(t, o)
			f.check(t, "PATCH 192.0.2.2 proxied=false")
			f.run(t, o)
			f.check(t, "PATCH 192.0.2.2 proxied=false")
		})
	}
}

func TestAuditScheduleMonitorMode(t *testing.T) {
	for _, mode := range []string{"switch", "notify"} {
		t.Run(mode, func(t *testing.T) {
			f := newAuditSchedule(t, false)
			o := f.save(t, "monitors", store.Object{}, map[string]any{
				"record_id": "r1", "probe": "http", "target": f.base + "/health", "mode": mode,
				"frequency_seconds": 60, "timeout_seconds": 3, "failures": 1, "recoveries": 1,
				"main_value": "192.0.2.1", "backup_value": "192.0.2.2",
			})
			if mode == "notify" {
				o = f.run(t, o)
				f.check(t)
				var before automation.MonitorData
				if err := json.Unmarshal(o.Data, &before); err != nil || before.State.LastProbe.StatusCode != 503 {
					t.Fatalf("expected failed probe, got %v %v", before.State, err)
				}
				t.Logf("notify switched=%v observed=%s", before.State.Switched, before.State.Observed)
				o = f.save(t, "monitors", o, map[string]any{"mode": "switch"})
			}
			o = f.run(t, o)
			var current automation.MonitorData
			if err := json.Unmarshal(o.Data, &current); err != nil || current.Mode != "switch" || current.State.LastProbe.StatusCode != 503 {
				t.Fatalf("mode or probe mismatch: %v %v", current, err)
			}
			if current.State.ConsecutiveFailures != 1 || !current.State.Switched || current.State.Observed != "backup" {
				t.Fatalf("unexpected failover state: %+v", current.State)
			}
			f.check(t, "PATCH 192.0.2.2 proxied=false")
		})
	}
}

func TestAuditScheduleMonitorRebind(t *testing.T) {
	f := newAuditSchedule(t, true)
	f.addRecord("test.site.invalid", false)
	o := f.save(t, "monitors", store.Object{}, map[string]any{
		"record_id": "r1", "probe": "http", "target": f.base + "/health", "mode": "switch",
		"frequency_seconds": 60, "timeout_seconds": 3, "failures": 1, "recoveries": 1,
		"main_value": "192.0.2.1", "backup_value": "192.0.2.2", "proxied": false,
	})
	state := func(o store.Object) automation.MonitorState {
		t.Helper()
		var data automation.MonitorData
		if err := json.Unmarshal(o.Data, &data); err != nil {
			t.Fatal(err)
		}
		return data.State
	}
	const first = "PATCH 192.0.2.2 proxied=false"
	const second = "PATCH 192.0.2.4 proxied=false"
	o = f.run(t, o)
	f.check(t, first)
	o = f.save(t, "monitors", o, map[string]any{"frequency_seconds": 30, "state": map[string]any{"run_count": 999}})
	if s := state(o); !s.Switched || s.RunCount != 1 || s.ConsecutiveFailures != 1 {
		t.Fatalf("unrelated edit changed server-owned state: %+v", s)
	}
	o = f.save(t, "monitors", o, map[string]any{"record_id": "r2", "main_value": "192.0.2.3", "backup_value": "192.0.2.4", "failures": 2})
	if s := state(o); s.RunCount != 1 || s.Switched || s.Healthy != nil || s.Observed != "" || s.ConsecutiveFailures != 0 {
		t.Fatalf("old binding state leaked: %+v", s)
	}
	o = f.run(t, o)
	f.check(t, first)
	o = f.run(t, o)
	f.check(t, first, second)
	// Re-probe with a healthy endpoint while the new record is on backup.
	// Clearing Switched without looking up r2 would miss this recovery.
	o = f.save(t, "monitors", o, map[string]any{"target": f.base + "/healthy"})
	o = f.run(t, o)
	f.check(t, first, second, "PATCH 192.0.2.3 proxied=false")
	if s := state(o); s.RunCount != 4 || s.Switched || s.Observed != "main" || s.ConsecutiveRecoveries != 1 {
		t.Fatalf("recovery not recorded: %+v", s)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.records[0]["content"] != "192.0.2.2" || f.records[1]["content"] != "192.0.2.3" {
		t.Fatalf("wrong DNS target after rebind: %v", f.records)
	}
}

func TestMonitorConfigurationInvalidatesOnlyRelevantObservations(t *testing.T) {
	for _, tc := range []struct {
		mode, edit string
		reset      bool
	}{
		{"switch", `{"record_id":"r2"}`, true},
		{"switch", `{"backup_value":"192.0.2.9"}`, true},
		{"switch", `{"mode":"disable"}`, true},
		{"switch", `{"name":"new","tls_verify":true,"frequency_seconds":120}`, false},
		{"disable", `{"tls_verify":false}`, true},
		{"conditional", `{"condition_ids":["a","c"]}`, true},
		{"conditional", `{"condition_threshold":1}`, true},
		{"conditional", `{"condition_ids":["a","b"],"target":"unused"}`, false},
	} {
		before := json.RawMessage(fmt.Sprintf(`{"mode":%q,"record_id":"r1","tls_verify":true,"condition_ids":["a","b"],"state":{"run_count":7,"healthy":false,"switched":true,"consecutive_failures":4}}`, tc.mode))
		raw, err := configurationData("monitors", before, json.RawMessage(tc.edit))
		if err != nil {
			t.Fatal(err)
		}
		var data automation.MonitorData
		if err = json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		s := data.State
		if s.RunCount != 7 || (s.Healthy == nil) != tc.reset || s.Switched == tc.reset || (s.ConsecutiveFailures == 0) != tc.reset {
			t.Errorf("mode %s edit %s: unexpected runtime state %+v", tc.mode, tc.edit, s)
		}
	}
}

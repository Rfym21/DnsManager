package httpapi

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestMCPLegacyTasksAndPartialEdits(t *testing.T) {
	f := newLegacyFixture(t)
	call := mcpProtocolClient(t, f.a)
	ctx := context.Background()
	created := requireMCPResult(t, call("dmonitor_manage", map[string]any{"action": "add", "did": f.domain.ID, "rr": "www", "recordid": "r1", "recordinfo": map[string]any{"Value": "192.0.2.1"}, "main_value": "192.0.2.1", "backup_value": "192.0.2.2", "type": 2, "checktype": 1, "frequency": 20, "tcpport": 443, "cycle": 4, "timeout": 3, "remark": "monitor fixture"}), false)
	id := created["id"].(string)
	o, err := f.a.Store.Object(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	var initial automation.MonitorData
	json.Unmarshal(o.Data, &initial)
	if o.DomainID != f.domain.ID || initial.RecordID != "r1" || initial.Mode != "switch" || initial.Protocol != "tcp" || initial.FrequencySeconds != 20 || initial.Port != 443 || initial.Failures != 4 || initial.Target != "192.0.2.1" {
		t.Fatal("incorrect legacy monitor translation")
	}
	requireMCPResult(t, call("dmonitor_manage", map[string]any{"action": "edit", "id": id, "timeout": 2}), false)
	o, err = f.a.Store.Object(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	var edited automation.MonitorData
	json.Unmarshal(o.Data, &edited)
	initial.TimeoutSeconds = 2
	if !reflect.DeepEqual(initial, edited) || o.DomainID != f.domain.ID {
		t.Fatal("partial monitor edit replaced omitted configuration")
	}
	created = requireMCPResult(t, call("schedule_manage", map[string]any{"action": "add", "did": f.domain.ID, "rr": "www", "recordid": "r1", "recordinfo": map[string]any{"Type": "A", "Name": "www", "Value": "192.0.2.1", "TTL": 600, "Status": "1", "Line": "default"}, "type": 1, "cycle": 1, "switchdate": "3", "switchtime": "21:30", "switchtype": 0, "value": "192.0.2.2", "line": ""}), false)
	scheduleID := created["id"].(string)
	o, err = f.a.Store.Object(ctx, scheduleID)
	if err != nil {
		t.Fatal(err)
	}
	var scheduled automation.ScheduleData
	json.Unmarshal(o.Data, &scheduled)
	if scheduled.Record.Value != "192.0.2.2" || scheduled.Record.Type != "A" || scheduled.Record.TTL != 600 || scheduled.Schedule.Mode != "weekly" || scheduled.Schedule.Weekday != 3 || scheduled.Schedule.Time != "21:30" || scheduled.ProxyMode != "keep" {
		t.Fatal("incorrect legacy schedule translation")
	}
	requireMCPResult(t, call("schedule_manage", map[string]any{"action": "edit", "id": scheduleID, "switchtime": "09:05", "line": "1"}), false)
	o, _ = f.a.Store.Object(ctx, scheduleID)
	var next automation.ScheduleData
	json.Unmarshal(o.Data, &next)
	scheduled.Schedule.Time = "09:05"
	scheduled.ProxyMode = "on"
	if !reflect.DeepEqual(scheduled, next) {
		t.Fatal("partial schedule edit replaced omitted configuration")
	}
	if err = f.a.Store.SaveSetting(ctx, "optimization", automation.OptimizationData{SourceProvider: "xingpingcn"}); err != nil {
		t.Fatal(err)
	}
	created = requireMCPResult(t, call("optimizeip_manage", map[string]any{"action": "add", "did": f.domain.ID, "rr": "www,cdn", "type": 1, "ip_type": "v4", "recordnum": 3, "cdn_type": 1}), false)
	o, _ = f.a.Store.Object(ctx, created["id"].(string))
	var opt automation.OptimizationData
	json.Unmarshal(o.Data, &opt)
	if opt.SourceProvider != "xingpingcn" || opt.LineMode != "telecom_default" || !reflect.DeepEqual(opt.RecordNames, []string{"www", "cdn"}) || opt.RecordCount != 3 || opt.TTL != 600 || opt.SourceConfig["cdn_type"] != "1" {
		t.Fatal("incorrect legacy optimization translation")
	}
	requireMCPResult(t, call("optimizeip_manage", map[string]any{"action": "edit", "id": o.ID, "ttl": 900}), false)
	updated, _ := f.a.Store.Object(ctx, o.ID)
	var updatedOpt automation.OptimizationData
	json.Unmarshal(updated.Data, &updatedOpt)
	opt.TTL = 900
	if !reflect.DeepEqual(opt, updatedOpt) {
		t.Fatal("partial optimization edit replaced omitted configuration")
	}
}

func TestMCPMonitorStatisticsHistoryAndCleanup(t *testing.T) {
	f := newLegacyFixture(t)
	call := mcpProtocolClient(t, f.a)
	ctx := context.Background()
	created := requireMCPResult(t, call("dmonitor_manage", map[string]any{"action": "add", "did": f.domain.ID, "rr": "www", "recordid": "r1", "main_value": "192.0.2.1", "type": 1, "checktype": 1}), false)
	id := created["id"].(string)
	for _, switched := range []bool{true, false} {
		if err := f.a.Store.Audit(ctx, f.admin.ID, "monitor.switch", "monitors", id, f.domain.ID, "", map[string]any{"switched": switched}); err != nil {
			t.Fatal(err)
		}
	}
	worker, _ := store.ID()
	t.Cleanup(func() { f.a.Store.DB.Exec("DELETE FROM worker_heartbeats WHERE worker_id=?", worker) })
	if _, err := f.a.Store.DB.ExecContext(ctx, "INSERT INTO worker_heartbeats(worker_id,capabilities,last_seen) VALUES(?,'{}',?)", worker, time.Now()); err != nil {
		t.Fatal(err)
	}
	stats := requireMCPResult(t, call("dmonitor_query", map[string]any{"action": "overview"}), false)
	if stats["total"].(float64) < 1 || stats["switch_count_24h"].(float64) < 2 || stats["worker_running"] != true {
		t.Fatal("missing monitor statistics", stats)
	}
	info := requireMCPResult(t, call("dmonitor_query", map[string]any{"action": "info", "id": id}), false)
	if info["object"] == nil || info["switch_count_24h"] != float64(2) {
		t.Fatal("missing per-monitor statistics")
	}
	history := requireMCPResult(t, call("dmonitor_query", map[string]any{"action": "logs", "id": id, "log_action": 1, "pagesize": 1}), false)
	if len(history["items"].([]any)) != 1 || history["pagination"].(map[string]any)["total"] != float64(1) {
		t.Fatal("monitor history filter or pagination missing")
	}
	if _, err := f.a.Store.DB.ExecContext(ctx, "UPDATE audit_events SET created_at=? WHERE action='monitor.switch' AND resource_id=?", time.Now().AddDate(0, 0, -8), id); err != nil {
		t.Fatal(err)
	}
	requireMCPResult(t, call("dmonitor_manage", map[string]any{"action": "clean_logs", "days": 7}), false)
	history = requireMCPResult(t, call("dmonitor_query", map[string]any{"action": "logs", "id": id}), false)
	if len(history["items"].([]any)) != 0 {
		t.Fatal("cleanup did not clear old policy history")
	}
	var retained int
	if err := f.a.Store.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_events WHERE action='monitor.switch' AND resource_id=?", id).Scan(&retained); err != nil || retained != 2 {
		t.Fatal("cleanup removed audit evidence", retained, err)
	}
}

func TestMCPCertificateExportsReplacementAndProcessLogs(t *testing.T) {
	a := testAPI(t)
	call := mcpProtocolClient(t, a)
	chain, key := materialFixture(t, 41)
	created := requireMCPResult(t, call("cert_order_manage", map[string]any{"action": "add", "aid": -1, "name": "manual", "fullchain": chain, "privatekey": key}), false)
	id := created["id"].(string)
	export := requireMCPResult(t, call("cert_order_query", map[string]any{"action": "get", "id": id}), false)
	if export["crt"] != chain || export["key"] != key || export["pfx"] != nil {
		t.Fatal("incomplete certificate export")
	}
	export = requireMCPResult(t, call("cert_order_query", map[string]any{"action": "get", "id": id, "include_pfx": true}), false)
	raw, err := base64.StdEncoding.DecodeString(export["pfx"].(string))
	if err != nil || len(raw) == 0 {
		t.Fatal("invalid PFX export")
	}
	private, leaf, _, err := pkcs12.DecodeChain(raw, export["pfx_password"].(string))
	if err != nil || private == nil || leaf.SerialNumber.Int64() != 41 {
		t.Fatal("unusable PFX export", err)
	}
	if chain, err := x509.ParseCertificate(leaf.Raw); err != nil || chain.DNSNames[0] != "material.example.invalid" {
		t.Fatal("wrong PFX certificate", err)
	}
	chain, key = materialFixture(t, 42)
	requireMCPResult(t, call("cert_order_manage", map[string]any{"action": "edit", "id": id, "fullchain": chain, "privatekey": key}), false)
	export = requireMCPResult(t, call("cert_order_query", map[string]any{"action": "get", "id": id}), false)
	if export["crt"] != chain || export["key"] != key {
		t.Fatal("manual certificate edit did not replace materials")
	}
	o, err := a.Store.Object(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	j, err := a.Store.CreateJob(context.Background(), store.Job{Kind: "certificates", OwnerID: o.OwnerID, ResourceID: id, Payload: json.RawMessage("{}")})
	if err != nil {
		t.Fatal(err)
	}
	requireMCPResult(t, call("cert_order_query", map[string]any{"action": "show_log", "processid": j.ID}), false)
	requireMCPResult(t, call("cert_order_query", map[string]any{"action": "show_log", "id": id}), false)
	if response := call("dmonitor_query", map[string]any{"action": "show_log", "processid": j.ID}); response.Error == nil {
		t.Fatal("mismatched log resource accepted")
	}
}

func TestMCPGlobalQuotaAndDomainCreation(t *testing.T) {
	a := testAPI(t)
	call := mcpProtocolClient(t, a)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/get_license" || r.URL.Query().Get("license") != "offline-fixture" {
			t.Error("quota protocol mismatch")
		}
		json.NewEncoder(w).Encode(map[string]any{"code": 200, "count": 17})
	}))
	defer remote.Close()
	if err := a.Store.SaveSetting(context.Background(), "optimization", automation.OptimizationData{SourceProvider: "wetest", SourceConfig: map[string]string{"api_base": remote.URL, "key": "offline-fixture"}}); err != nil {
		t.Fatal(err)
	}
	quota := requireMCPResult(t, call("optimizeip_query", map[string]any{"action": "api_balance"}), false)
	if quota["items"].([]any)[0].(map[string]any)["result"].(map[string]any)["remaining"] != float64(17) {
		t.Fatal("global quota missing")
	}
	ctx := context.Background()
	account, err := a.Store.SaveAccount(ctx, store.Account{Name: "fixture", Provider: "cloudflare", Config: map[string]string{"api_token": "offline"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	p := &domainCreatorFixture{}
	a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return p, nil }
	created := requireMCPResult(t, call("domain_manage", map[string]any{"action": "add", "body": map[string]any{"aid": account.ID, "name": "zone.invalid", "method": 1}}), false)
	id := created["id"].(string)
	if p.calls != 1 {
		t.Fatal("MCP did not create platform zone")
	}
	requireMCPResult(t, call("domain_manage", map[string]any{"action": "batch_set_notice", "ids": []string{id}, "is_notice": true}), false)
	d, err := a.Store.Domain(ctx, id)
	if err != nil || !d.ExpiryNoticeEnabled {
		t.Fatal("MCP batch notice not saved", err)
	}
}

func TestMCPAccountEditsAndLegacyListFilters(t *testing.T) {
	f := newLegacyFixture(t)
	call := mcpProtocolClient(t, f.a)
	ctx := context.Background()
	issuer := requireMCPResult(t, call("cert_account_manage", map[string]any{"action": "add", "type": "letsencrypt", "name": "issuer", "config": map[string]any{"email": "old@example.invalid", "directory_url": "https://acme.invalid/directory"}}), false)
	issuerID := issuer["id"].(string)
	requireMCPResult(t, call("cert_account_manage", map[string]any{"action": "edit", "id": issuerID, "config": map[string]any{"email": "new@example.invalid"}}), false)
	storedIssuer, err := f.a.Store.Object(ctx, issuerID)
	if err != nil {
		t.Fatal(err)
	}
	var issuerData struct{ Config map[string]string }
	json.Unmarshal(storedIssuer.Data, &issuerData)
	if issuerData.Config["email"] != "new@example.invalid" || issuerData.Config["directory_url"] != "https://acme.invalid/directory" {
		t.Fatal("partial account edit discarded existing configuration")
	}
	account, err := f.a.Store.Account(ctx, f.domain.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	requireMCPResult(t, call("dns_account_manage", map[string]any{"action": "edit", "id": account.ID, "remark": "saved without a name"}), false)
	savedAccount, err := f.a.Store.Account(ctx, account.ID)
	if err != nil || savedAccount.Name != account.Name || savedAccount.Remark != "saved without a name" {
		t.Fatal("partial DNS account edit changed omitted name", err)
	}
	requireMCPResult(t, call("domain_manage", map[string]any{"action": "edit", "id": f.domain.ID, "is_notice": true, "expiretime": "2030-02-03 04:05:06"}), false)
	d, err := f.a.Store.Domain(ctx, f.domain.ID)
	if err != nil || !d.ExpiryNoticeEnabled || d.ExpiresAt == nil || d.ExpiresAt.UTC().Format(time.RFC3339) != "2030-02-02T20:05:06Z" {
		t.Fatal("legacy domain date/notice edit failed", err)
	}
	info := requireMCPResult(t, call("domain_query", map[string]any{"action": "info", "id": f.domain.ID}), false)
	if info["capabilities"] == nil || info["lines"] == nil || info["min_ttl"] == nil {
		t.Fatal("domain info omitted DNS capabilities")
	}
	chain, key := materialFixture(t, 61)
	cert := requireMCPResult(t, call("cert_order_manage", map[string]any{"action": "add", "aid": -1, "name": "list certificate", "fullchain": chain, "privatekey": key}), false)
	certID := cert["id"].(string)
	list := requireMCPResult(t, call("cert_order_query", map[string]any{"action": "list", "id": certID, "domain": "material.example.invalid", "status": "3", "pagesize": 1}), false)
	if list["pagination"].(map[string]any)["total"] != float64(1) || list["items"].([]any)[0].(map[string]any)["id"] != certID {
		t.Fatal("legacy certificate list filters ignored")
	}
	list = requireMCPResult(t, call("cert_order_query", map[string]any{"action": "list", "id": certID, "status": "7"}), false)
	if list["pagination"].(map[string]any)["total"] != float64(0) {
		t.Fatal("expired certificate filter ignored")
	}
	deployAccount := requireMCPResult(t, call("cert_account_manage", map[string]any{"action": "add", "deploy": 1, "type": "samwaf", "name": "deployment fixture", "config": map[string]any{"url": "https://samwaf.invalid", "api_key": "offline"}}), false)
	dep := requireMCPResult(t, call("cert_deploy_manage", map[string]any{"action": "add", "aid": deployAccount["id"], "oid": certID, "config": map[string]any{"id": "preserved-id", "memo": "before"}}), false)
	depID := dep["id"].(string)
	requireMCPResult(t, call("cert_deploy_manage", map[string]any{"action": "edit", "id": depID, "config": map[string]any{"memo": "after"}}), false)
	storedDep, err := f.a.Store.Object(ctx, depID)
	if err != nil {
		t.Fatal(err)
	}
	var depData automation.DeploymentData
	json.Unmarshal(storedDep.Data, &depData)
	if depData.Target["id"] != "preserved-id" || depData.Target["memo"] != "after" {
		t.Fatal("partial deployment edit discarded existing target")
	}
	j, err := f.a.Store.CreateJob(ctx, store.Job{Kind: "deployments", OwnerID: storedDep.OwnerID, ResourceID: depID, Payload: json.RawMessage("{}")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.a.Store.DB.ExecContext(ctx, "UPDATE jobs SET state='succeeded' WHERE id=?", j.ID); err != nil {
		t.Fatal(err)
	}
	list = requireMCPResult(t, call("cert_deploy_query", map[string]any{"action": "list", "oid": certID, "type": "samwaf", "domain": "material.example.invalid", "status": "1"}), false)
	if list["pagination"].(map[string]any)["total"] != float64(1) || list["items"].([]any)[0].(map[string]any)["id"] != depID {
		t.Fatal("legacy deployment filters ignored")
	}
	label := "optimization-" + f.domain.ID
	opt := requireMCPResult(t, call("optimizeip_manage", map[string]any{"action": "add", "did": f.domain.ID, "rr": "www", "remark": label, "source_provider": "xingpingcn", "ip_type": "v4"}), false)
	list = requireMCPResult(t, call("optimizeip_query", map[string]any{"action": "list", "kw": label, "type": 2}), false)
	if list["pagination"].(map[string]any)["total"] != float64(1) || list["items"].([]any)[0].(map[string]any)["id"] != opt["id"] {
		t.Fatal("legacy optimization remark search ignored")
	}
}

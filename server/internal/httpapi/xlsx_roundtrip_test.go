package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/xuri/excelize/v2"
)

type excelProvider struct {
	exportFixture
	kind    string
	created []dns.Record
}

func (p *excelProvider) Descriptor() dns.Descriptor {
	descriptor, _ := dns.Lookup(p.kind)
	return descriptor
}

func (p *excelProvider) Lines(context.Context) ([]dns.Line, error) {
	if p.kind == "cloudflare" || p.kind == "aliyunesa" {
		return []dns.Line{{ID: "0", Name: "仅DNS"}, {ID: "1", Name: "代理"}}, nil
	}
	return []dns.Line{{ID: "default", Name: "默认"}}, nil
}

func (p *excelProvider) CreateRecord(_ context.Context, record dns.Record) (dns.Record, error) {
	p.created = append(p.created, record)
	return record, nil
}

func uploadExcelPreview(t *testing.T, a *API, domainID, cookie, csrf string, raw []byte) importPreview {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("domain_id", domainID); err != nil {
		t.Fatal(err)
	}
	file, err := writer.CreateFormFile("file", "records.xlsx")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/v1/record-imports/preview", &body)
	req.RemoteAddr = "127.0.0.1:10100"
	req.AddCookie(&http.Cookie{Name: "dnsmgr_session", Value: cookie})
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Origin", "http://localhost")
	w := httptest.NewRecorder()
	a.Router.ServeHTTP(w, req)
	var preview importPreview
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &preview) != nil {
		t.Fatalf("preview failed: %d %s", w.Code, w.Body.String())
	}
	return preview
}

func TestExcelRoundTripThroughBatch(t *testing.T) {
	t.Setenv("TEST_DATABASE_DSN", "")
	t.Setenv("TEST_DATABASE_DSN_FILE", "")
	ctx := t.Context()
	a := testAPI(t)
	_, cookie, csrf := testUser(t, a, "admin")
	providers := map[string]*excelProvider{}
	domains := map[string]store.Domain{}
	for _, kind := range []string{"huawei", "cloudflare"} {
		account, err := a.Store.SaveAccount(ctx, store.Account{Name: kind, Provider: kind, Config: map[string]string{}}, true)
		if err != nil {
			t.Fatal(err)
		}
		name := kind + ".example.invalid"
		domains[kind], err = a.Store.AddDomain(ctx, store.Domain{AccountID: account.ID, Name: name, ASCIIName: name, ProviderDomainID: "fixture"})
		if err != nil {
			t.Fatal(err)
		}
		providers[kind] = &excelProvider{kind: kind}
	}
	a.DNSFactory = func(kind string, _ map[string]string, _, _ string) (dns.Provider, error) { return providers[kind], nil }
	priority := 10
	records := []dns.Record{
		{ID: "set-a", Name: "www", Type: "A", Value: "192.0.2.1", Values: []string{"192.0.2.1", "192.0.2.2"}, TTL: 300, Enabled: false},
		{ID: "set-txt", Name: "txt", Type: "TXT", Value: "plain", Values: []string{"plain", "=SUM(1,2)", " leading and trailing "}, TTL: 600, Enabled: true},
		{ID: "set-mx", Name: "mail", Type: "MX", Value: "mx1.invalid", Values: []string{"mx1.invalid", "mx2.invalid"}, Priority: &priority, TTL: 600, Enabled: true, Metadata: json.RawMessage(`{"records":["10 mx1.invalid.","25 mx2.invalid."],"private":"not-for-export"}`)},
		{ID: "set-equal", Name: "other", Type: "MX", Value: "mx1.invalid", Values: []string{"mx1.invalid", "mx2.invalid"}, Priority: &priority, TTL: 600, Enabled: true, Metadata: json.RawMessage(`{"records":["10 mx1.invalid.","10 mx2.invalid."]}`)},
	}
	providers["huawei"].records = records
	export := requestAPI(a, "GET", "/api/v1/domains/"+domains["huawei"].ID+"/records-export", cookie, "", nil)
	var result struct{ Content string }
	if export.Code != http.StatusOK || json.Unmarshal(export.Body.Bytes(), &result) != nil {
		t.Fatal(export.Code, export.Body.String())
	}
	raw, err := base64.StdEncoding.DecodeString(result.Content)
	if err != nil {
		t.Fatal(err)
	}
	book, err := excelize.OpenReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer book.Close()
	if formula, err := book.GetCellFormula("Sheet1", "C5"); err != nil || formula != "" {
		t.Fatal("secondary TXT value exported as formula", formula, err)
	}
	rows, err := book.GetRows("Sheet1")
	if err != nil || len(rows) != 10 {
		t.Fatal(err, len(rows))
	}
	for _, row := range rows {
		if strings.Contains(strings.Join(row, " "), "not-for-export") {
			t.Fatal("provider metadata leaked")
		}
	}
	preview := uploadExcelPreview(t, a, domains["huawei"].ID, cookie, csrf, raw)
	if len(preview.Items) != 5 || len(preview.Issues) != 1 || !strings.Contains(preview.Issues[0].Message, "不同优先级") || preview.Items[2].Valid || preview.Items[3].Valid {
		t.Fatalf("mixed-priority MX group not rejected intact: %+v", preview)
	}
	var valid []dns.Record
	for _, item := range preview.Items {
		if item.Valid {
			valid = append(valid, item.Record)
		}
	}
	batch := map[string]any{"domain_ids": []string{domains["huawei"].ID}, "operation": "create", "records": valid}
	review := requestAPI(a, "POST", "/api/v1/record-batches", cookie, csrf, batch)
	var challenge BatchRiskChallenge
	if review.Code != 422 || json.Unmarshal(review.Body.Bytes(), &challenge) != nil || challenge.Risk.Confirmation == "" {
		t.Fatal("MX import was not challenged", review.Code, review.Body.String())
	}
	batch["risk_confirmation"] = challenge.Risk.Confirmation
	queued := requestAPI(a, "POST", "/api/v1/record-batches", cookie, csrf, batch)
	if queued.Code != http.StatusAccepted {
		t.Fatal(queued.Code, queued.Body.String())
	}
	job, err := a.Store.ClaimJob(ctx, "excel-test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	runner := automation.Runner{Store: a.Store, DNSFactory: a.DNSFactory}
	if _, err = runner.Handlers()["record_batch"](ctx, job); err != nil {
		t.Fatal(err)
	}
	created := providers["huawei"].created
	if len(created) != 3 {
		t.Fatalf("unexpected batch: %+v", created)
	}
	for i, original := range []dns.Record{records[0], records[1], records[3]} {
		got := created[i]
		if got.ID != "" || got.Metadata != nil || got.Value != original.Value || !slices.Equal(got.Values, original.Values) || got.Enabled != original.Enabled || got.TTL != original.TTL {
			t.Fatalf("RRset not preserved: %+v", got)
		}
	}
	if created[2].Priority == nil || *created[2].Priority != priority {
		t.Fatal("shared priority lost")
	}
	preview = uploadExcelPreview(t, a, domains["cloudflare"].ID, cookie, csrf, raw)
	if len(preview.Items) != 9 || len(preview.Issues) != 0 || len(preview.Warnings) != 4 || preview.Items[0].Enabled || preview.Items[1].Enabled {
		t.Fatalf("single-value target lost records or statuses: %+v", preview)
	}
	for i, n := range []int{10, 25} {
		item := preview.Items[5+i]
		if len(item.Values) != 0 || item.Value != records[2].Values[i] || item.Priority == nil || *item.Priority != n || !item.Valid {
			t.Fatalf("individual MX priority lost: %+v", item)
		}
	}
	providers["cloudflare"].records = []dns.Record{{Name: "edge", Type: "A", Value: "192.0.2.8", Enabled: false, Line: "1", Proxied: true, TTL: 300}}
	export = requestAPI(a, "GET", "/api/v1/domains/"+domains["cloudflare"].ID+"/records-export", cookie, "", nil)
	if export.Code != http.StatusOK || json.Unmarshal(export.Body.Bytes(), &result) != nil {
		t.Fatal(export.Code, export.Body.String())
	}
	raw, err = base64.StdEncoding.DecodeString(result.Content)
	if err != nil {
		t.Fatal(err)
	}
	preview = uploadExcelPreview(t, a, domains["cloudflare"].ID, cookie, csrf, raw)
	if len(preview.Items) != 1 || !preview.Items[0].Valid || !preview.Items[0].Proxied || preview.Items[0].Enabled || preview.Items[0].Line != "1" {
		t.Fatalf("disabled proxy record changed: %+v", preview)
	}
}

func TestExcelImportStatusAndProxyCapabilities(t *testing.T) {
	for _, tc := range []struct {
		name, provider, kind, enabled, proxied, line string
		wantEnabled, wantProxy                       bool
		wantLine, issue                              string
	}{
		{"preserve disabled and proxied", "cloudflare", "A", " FaLsE ", "TRUE", "1", false, true, "1", ""},
		{"explicit off overrides proxy line", "cloudflare", "A", "启用", "0", "1", true, false, "0", ""},
		{"explicit proxy sets proxy line", "aliyunesa", "A", "1", "已代理", "0", true, true, "1", ""},
		{"disabled unavailable", "aws", "A", "已暂停", "否", "default", false, false, "default", "unsupported_disabled"},
		{"proxy unavailable", "huawei", "A", "0", "1", "default", false, true, "default", "unsupported_proxy"},
		{"proxy unavailable on TXT", "cloudflare", "TXT", "on", "true", "1", true, true, "1", "unsupported_proxy"},
		{"bad enabled", "huawei", "A", "incorrect", "false", "default", false, false, "default", "invalid_enabled"},
		{"bad proxy", "huawei", "A", "true", "???", "default", true, false, "default", "invalid_proxied"},
		{"blank explicit status", "huawei", "A", "", "false", "default", false, false, "default", "invalid_enabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &excelProvider{kind: tc.provider}
			lines, _ := provider.Lines(t.Context())
			rows := [][]string{{"主机记录", "类型", "记录值", "状态", "代理", "线路"}, {"www", tc.kind, "192.0.2.1", tc.enabled, tc.proxied, tc.line}}
			p, err := normalizeImportRows(rows, lines, 1, "example.invalid", provider.Descriptor().Capabilities)
			if err != nil {
				t.Fatal(err)
			}
			p.prepareForProvider(provider.Descriptor(), lines)
			if len(p.Items) != 1 {
				t.Fatal(p)
			}
			item := p.Items[0]
			if item.Enabled != tc.wantEnabled || item.Proxied != tc.wantProxy || item.Line != tc.wantLine || item.Valid != (tc.issue == "") {
				t.Fatal(item, p.Issues)
			}
			if tc.issue != "" && (len(p.Issues) != 1 || p.Issues[0].Code != tc.issue || p.Issues[0].Row != 2) {
				t.Fatal(p.Issues)
			}
			if tc.line != tc.wantLine && (len(p.Warnings) != 1 || p.Warnings[0].Code != "proxy_line_adjusted") {
				t.Fatal("proxy line conflict not reported", p.Warnings)
			}
		})
	}
	provider := &excelProvider{kind: "cloudflare"}
	lines, _ := provider.Lines(t.Context())
	p, err := normalizeImportRows([][]string{{"name", "type", "value", "line"}, {"www", "A", "192.0.2.1", "1"}}, lines, 1, "example.invalid", provider.Descriptor().Capabilities)
	if err != nil {
		t.Fatal(err)
	}
	p.prepareForProvider(provider.Descriptor(), lines)
	if len(p.Items) != 1 || !p.Items[0].Enabled || !p.Items[0].Proxied || !p.Items[0].Valid {
		t.Fatalf("legacy line lost: %+v", p)
	}
}

func TestExcelRejectsIncompleteGroupAndInconsistentMX(t *testing.T) {
	for _, kind := range []string{"huawei", "cloudflare"} {
		target, _ := dns.Lookup(kind)
		rows := [][]string{
			{"name", "type", "value", "enabled", "rrset", "rrset_size", "priority"},
			{"missing", "A", "192.0.2.1", "true", "1", "2"},
			{"invalid", "A", "192.0.2.1", "true", "2", "2"},
			{"mixed", "A", "192.0.2.1", "true", "3", "2"},
			{"invalid", "A", "bad-ip", "true", "2", "2"},
			{"mixed", "A", "192.0.2.2", "false", "3", "2"},
			{"mail", "MX", "mx1.invalid", "true", "4", "2", "10"},
			{"mail", "MX", "mx2.invalid", "true", "4", "2", ""},
		}
		p, err := normalizeImportRows(rows, nil, 1, "example.invalid", target.Capabilities)
		if err != nil {
			t.Fatal(err)
		}
		p.prepareForProvider(target, nil)
		if len(p.Items) != 7 || len(p.Issues) < 4 {
			t.Fatal(p)
		}
		for _, item := range p.Items {
			if item.Valid {
				t.Fatalf("partial %s group accepted: %+v", kind, item)
			}
		}
	}
	for _, metadata := range []string{
		"",
		`{"records":["10 mx1.invalid."]}`,
		`{"records":["10 mx1.invalid.","65536 mx2.invalid."]}`,
		`{"records":["10 mx1.invalid.","20 wrong.invalid."]}`,
	} {
		if _, err := exportRecordValues(dns.Record{Type: "MX", Values: []string{"mx1.invalid", "mx2.invalid"}, Metadata: json.RawMessage(metadata)}); err == nil {
			t.Fatalf("ambiguous priorities exported for %s", metadata)
		}
	}
}

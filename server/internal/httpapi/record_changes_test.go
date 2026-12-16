package httpapi

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

type changeNameFixture struct {
	*legacyDNSFixture
	records []dns.Record
}

func (p *changeNameFixture) ListRecords(context.Context, dns.ListOptions) (dns.RecordPage, error) {
	return dns.RecordPage{Rows: p.records, Total: len(p.records)}, nil
}
func (p *changeNameFixture) GetRecord(_ context.Context, id string) (dns.Record, error) {
	for _, r := range p.records {
		if r.ID == id {
			return r, nil
		}
	}
	return dns.Record{}, dns.ErrNotFound
}

func TestRecordChangeFallbackDefaultLineAndStaleExecution(t *testing.T) {
	f := newLegacyFixture(t)
	_, cookie, csrf := testUser(t, f.a, "admin")
	p := &changeNameFixture{legacyDNSFixture: f.provider, records: []dns.Record{
		{ID: "regional", Name: "www", Type: "A", Value: "192.0.2.1", TTL: 600, Line: "regional", Enabled: true},
		{ID: "default", Name: "www", Type: "A", Value: "192.0.2.2", TTL: 300, Line: "default", Remark: "keep", Enabled: true},
		{ID: "txt", Name: "www", Type: "TXT", Value: "text", TTL: 600, Line: "default", Enabled: true},
	}}
	f.a.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return p, nil }
	preview := requestAPI(f.a, "POST", "/api/v1/record-changes/preview", cookie, csrf, map[string]any{"domain_ids": []string{f.domain.ID}, "name": "www", "type": "CNAME", "value": "target.invalid"})
	var plans struct{ Items []recordChangePlan }
	if preview.Code != 200 || json.Unmarshal(preview.Body.Bytes(), &plans) != nil || len(plans.Items) != 1 || plans.Items[0].Error != "" {
		t.Fatal("record change preview failed", preview.Code, preview.Body.String())
	}
	records := plans.Items[0].Records
	if len(records) != 1 || records[0].ID != "default" || records[0].Type != "CNAME" || records[0].TTL != 300 || records[0].Remark != "keep" || records[0].Version == "" {
		t.Fatal("fallback or default-line preference lost", records)
	}
	queued := requestAPI(f.a, "POST", "/api/v1/record-batches", cookie, csrf, map[string]any{"domain_ids": []string{f.domain.ID}, "operation": "update", "records": records})
	if queued.Code != 202 {
		t.Fatal("could not queue preview", queued.Code, queued.Body.String())
	}
	var queuedBody struct{ Job struct{ ID string } }
	if err := json.Unmarshal(queued.Body.Bytes(), &queuedBody); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.a.Store.DB.Exec("DELETE FROM jobs WHERE id=?", queuedBody.Job.ID) })
	if _, err := f.a.Store.DB.Exec("UPDATE jobs SET next_run_at=? WHERE id=?", time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), queuedBody.Job.ID); err != nil {
		t.Fatal(err)
	}
	p.records[1].Value = "192.0.2.9"
	j, err := f.a.Store.ClaimJob(context.Background(), "fixture", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if j.ID != queuedBody.Job.ID {
		t.Fatal("claimed unrelated job")
	}
	runner := automation.Runner{Store: f.a.Store, DNSFactory: f.a.DNSFactory}
	result, err := runner.Handlers()["record_batch"](context.Background(), j)
	if err == nil || p.writes != 0 {
		t.Fatal("changed record overwritten", result, err, p.writes)
	}
	items, err := f.a.Store.JobItems(context.Background(), j.ID)
	if err != nil || len(items) != 1 || items[0].State != "failed" {
		t.Fatal("stale preview not reported as failed", items, err)
	}
}

func TestRecordChangePrefersExactTypeAndRetainsRegionalOnlyMatch(t *testing.T) {
	p := &changeNameFixture{legacyDNSFixture: &legacyDNSFixture{}, records: []dns.Record{
		{ID: "defaultA", Name: "www", Type: "A", Value: "192.0.2.1", TTL: 300, Line: "default", Enabled: true},
		{ID: "regionalCNAME", Name: "www", Type: "CNAME", Value: "old.invalid", TTL: 600, Line: "regional", Enabled: true},
	}}
	records, err := planRecordChange(context.Background(), p, "example.invalid", recordChangeRequest{Name: "www", Type: "CNAME", Value: "new.invalid"})
	if err != nil || len(records) != 1 || records[0].ID != "regionalCNAME" {
		t.Fatal("exact type was displaced by fallback", records, err)
	}
}

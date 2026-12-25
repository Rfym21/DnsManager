package automation

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cluster"
	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan/dnsfixture"
)

type clusterDNS struct{ *dnsfixture.Provider }

func (c clusterDNS) CreateRecord(ctx context.Context, row dns.Record) (dns.Record, error) {
	row.Version = "v1"
	return c.Provider.CreateRecord(ctx, row)
}
func (c clusterDNS) UpdateRecord(ctx context.Context, id string, row dns.Record) (dns.Record, error) {
	row.Version = "v2"
	return c.Provider.UpdateRecord(ctx, id, row)
}

func TestClusterPolicyLifecycle(t *testing.T) {
	ctx := t.Context()
	s := workerStore(t)
	admin := store.Principal{User: workerUser(t, s)}
	d := planDomain(t, s, "cloudflare")
	t.Cleanup(func() {
		for _, stmt := range []string{
			"DELETE FROM cluster_record_owners WHERE domain_id=?",
			"DELETE FROM cluster_sync_policies WHERE domain_id=?",
			"DELETE FROM zone_snapshot_refs WHERE snapshot_id IN (SELECT id FROM zone_snapshots WHERE domain_id=?)",
			"DELETE FROM dns_plans WHERE target_domain_id=?",
			"DELETE FROM zone_snapshots WHERE domain_id=?",
			"DELETE FROM zone_snapshot_payloads WHERE domain_id=?",
		} {
			if _, e := s.DB.Exec(stmt, d.ID); e != nil {
				t.Error(e)
			}
		}
	})
	var observation atomic.Int32
	observation.Store(1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/apis/networking.k8s.io/v1/namespaces/team/ingresses" || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("unexpected path or method")
			w.WriteHeader(403)
			return
		}
		value := observation.Load()
		uid := "abc"
		switch value {
		case -1:
			http.Error(w, "private upstream message", 503)
			return
		case -2:
			w.WriteHeader(404)
			return
		case -3:
			uid = "changed"
			value = 2
		case -4:
			fmt.Fprint(w, `{"kind":"IngressList","metadata":{"resourceVersion":"18"},"items":[{"metadata":{"name":"http","namespace":"team","uid":"abc"},"spec":{"rules":[{"host":"edge.example.test"},{"host":"new.example.test"}]},"status":{"loadBalancer":{"ingress":[{"ip":"192.0.2.1"}]}}}]}`)
			return
		}
		item := ""
		if value != 0 {
			item = fmt.Sprintf(`{"metadata":{"name":"http","namespace":"team","uid":%q},"spec":{"rules":[{"host":"edge.example.test"}]},"status":{"loadBalancer":{"ingress":[{"ip":"192.0.2.%d"}]}}}`, uid, value)
		}
		fmt.Fprintf(w, `{"kind":"IngressList","metadata":{"resourceVersion":"17"},"items":[%s]}`, item)
	}))
	defer server.Close()
	p, err := cluster.Create(ctx, s, cluster.Policy{DomainID: d.ID, OwnerID: admin.User.ID, Name: "Fixture", Namespace: "team", Endpoint: server.URL, Suffix: "example.test", Credentials: cluster.Credentials{Token: "fixture", CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))}})
	if err != nil {
		t.Fatal(err)
	}
	provider := clusterDNS{dnsfixture.New("cloudflare", nil)}
	runner := Runner{Store: s, DNSFactory: func(string, map[string]string, string, string) (dns.Provider, error) { return provider, nil }}
	worker := Worker{Store: s, ID: "cluster-fixture", Lease: time.Minute, Handlers: runner.Handlers()}
	refresh := func() {
		t.Helper()
		p, err = cluster.Get(ctx, s, p.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	execute := func(id, want string) {
		t.Helper()
		j, e := s.ClaimJob(ctx, worker.ID, worker.Lease)
		if e != nil || j.ID != id {
			t.Fatalf("claim %q got %q: %v", id, j.ID, e)
		}
		worker.execute(ctx, j)
		done, e := s.Job(ctx, id)
		if e != nil || done.State != want {
			t.Fatalf("%s wanted %s: %s %s %v", done.Kind, want, done.State, done.ErrorMessage, e)
		}
		refresh()
	}
	mode := func(m string) {
		t.Helper()
		p, err = cluster.Configure(ctx, s, p, m, nil)
		if err != nil {
			t.Fatal(m, err)
		}
	}
	observe := func(want string, scheduled bool) {
		t.Helper()
		var id string
		if scheduled {
			if _, e := s.DB.Exec("UPDATE cluster_sync_policies SET next_run_at=? WHERE id=?", time.Now().UTC().Add(-time.Minute), p.ID); e != nil {
				t.Fatal(e)
			}
			if e := runner.scheduleClusters(ctx); e != nil {
				t.Fatal(e)
			}
			refresh()
			id = p.JobID
			if e := runner.scheduleClusters(ctx); e != nil {
				t.Fatal(e)
			}
			refresh()
			if id != p.JobID {
				t.Fatal("scheduled twice")
			}
		} else {
			id, err = QueueClusterScan(ctx, s, admin, p.ID, p.Version)
			if err != nil {
				t.Fatal(err)
			}
		}
		if want == "failed" {
			execute(id, "failed")
			if p.ScanID != "" || p.LastError == "" {
				t.Fatal("failed list retained candidates")
			}
			return
		}
		execute(id, "succeeded")
		items, e := cluster.Report(ctx, s, p)
		if want == "relisted" {
			if e != nil || len(items) != 2 || items[0].Kind != "same" || items[1].Name != "new.example.test" || items[1].Kind != "create" {
				t.Fatal("new host missed after reconnect", items, e)
			}
			return
		}
		if e != nil || len(items) != 1 || items[0].Kind != want {
			t.Fatalf("want %s, got %+v %v", want, items, e)
		}
	}
	observe("create", false)
	if _, e := PrepareClusterPlan(ctx, s, admin, p.ID, p.Version, p.ScanID); e == nil {
		t.Fatal("preview created a plan")
	}
	mode("enabled")
	observe("create", true)
	if provider.Counts().Creates > 0 {
		t.Fatal("automatic write")
	}
	direction := d.AccountID + "/" + d.ID + ">" + d.AccountID + "/" + d.ID
	t.Setenv("DNS_PLAN_CREATE_ALLOW", direction)
	t.Setenv("DNS_PLAN_CHANGE_ALLOW", direction)
	submit := func() string {
		t.Helper()
		accepted, e := PrepareClusterPlan(ctx, s, admin, p.ID, p.Version, p.ScanID)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = PrepareClusterPlan(ctx, s, admin, p.ID, p.Version, p.ScanID); e == nil {
			t.Fatal("repeated scan created a second plan")
		}
		execute(accepted.JobID, "succeeded")
		b, e := loadPlan(ctx, s, accepted.PlanID)
		if e != nil {
			t.Fatal(e)
		}
		view, e := b.view(ctx, s)
		if e != nil || len(view.diff) != 1 {
			t.Fatal("plan mismatch", e)
		}
		q := DNSPlanApply{Version: b.Version, Keys: []string{view.diff[0].Key}, Confirm: true, ConfirmRisk: true, IdempotencyKey: b.ID}
		applied, e := SubmitDNSPlan(ctx, s, admin, b.ID, q, func(_ *database.Tx, i DNSPlanImpact) error {
			if len(i.Changes) != 1 || i.Changes[0].Operation == "delete" {
				t.Fatal("dangerous selection")
			}
			return nil
		})
		if e != nil {
			t.Fatal(e)
		}
		return applied.JobID
	}
	execute(submit(), "succeeded")
	if p.LastSyncAt == "" || p.LastSyncPlanID != p.PlanID {
		t.Fatal("missing confirmed sync")
	}
	firstPlan, candidate := p.PlanID, p.SnapshotID
	agePlan(t, s, firstPlan)
	if _, err := s.DB.Exec("UPDATE zone_snapshots SET created_at=? WHERE id=?", time.Now().UTC().AddDate(-1, 0, 0), candidate); err != nil {
		t.Fatal(err)
	}
	checkRetention := func(kept int) {
		t.Helper()
		if err := runner.cleanup(ctx); err != nil {
			t.Fatal(err)
		}
		assertPlanRetained(t, s, firstPlan, 2*kept, kept, 2*kept)
		var n int
		if err := s.DB.QueryRow("SELECT COUNT(*) FROM zone_snapshots WHERE id=?", candidate).Scan(&n); err != nil || n != kept {
			t.Fatal("unexpected retained candidate count", n, err)
		}
	}
	checkRetention(1)
	observe("same", false)
	if p.PlanID != "" || p.LastSyncPlanID != firstPlan {
		t.Fatal("relist lost confirmed receipt")
	}
	checkRetention(1)
	observation.Store(-1)
	observe("failed", true)
	observation.Store(-4)
	observe("relisted", true)
	observation.Store(2)
	observe("update", true)
	execute(submit(), "succeeded")
	checkRetention(0)
	observe("same", false)
	observation.Store(-2)
	observe("failed", false)
	observation.Store(-3)
	observe("conflict", false)
	observation.Store(0)
	observe("review", false)
	if _, e := PrepareClusterPlan(ctx, s, admin, p.ID, p.Version, p.ScanID); e == nil {
		t.Fatal("disappearance created a writable plan")
	}
	observation.Store(3)
	observe("update", false)
	old := submit()
	observation.Store(-3)
	execute(old, "failed")
	observation.Store(4)
	observe("update", false)
	old = submit()
	mode("paused")
	execute(old, "failed")
	mode("preview")
	old, err = QueueClusterScan(ctx, s, admin, p.ID, p.Version)
	if err != nil {
		t.Fatal(err)
	}
	mode("retired")
	execute(old, "failed")
	var count int
	if e := s.DB.QueryRow("SELECT COUNT(*) FROM cluster_record_owners WHERE domain_id=?", d.ID).Scan(&count); e != nil || count != 1 {
		t.Fatal("ownership missing", e)
	}
	if counts := provider.Counts(); counts.Creates != 1 || counts.Updates != 1 || counts.Deletes != 0 {
		t.Fatal("unexpected external mutation", counts)
	}
}

package httpapi

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan/dnsfixture"
)

type planRecoveryProvider struct {
	*dnsfixture.Provider
	calls                  int
	failAt                 int
	loseReply, unavailable bool
}

func (p *planRecoveryProvider) CreateRecord(ctx context.Context, r dns.Record) (dns.Record, error) {
	p.calls++
	if p.calls == p.failAt {
		if !p.loseReply {
			return dns.Record{}, &dns.RemoteError{Status: 429}
		}
		if _, err := p.Provider.CreateRecord(ctx, r); err != nil {
			return dns.Record{}, err
		}
		p.unavailable = true
		return dns.Record{}, context.DeadlineExceeded
	}
	return p.Provider.CreateRecord(ctx, r)
}
func (p *planRecoveryProvider) ListRecords(ctx context.Context, o dns.ListOptions) (dns.RecordPage, error) {
	if p.unavailable {
		return dns.RecordPage{}, context.DeadlineExceeded
	}
	return p.Provider.ListRecords(ctx, o)
}

func TestDNSPlanRecoveryAPI(t *testing.T) {
	for _, loseReply := range []bool{true, false} {
		t.Run(map[bool]string{true: "lost-reply", false: "rate-limited"}[loseReply], func(t *testing.T) {
			ctx := t.Context()
			a := testAPI(t)
			s := a.Store
			u, token, csrf := testUser(t, a, "restricted")
			actor := store.Principal{User: u}
			register := func(name string) store.Domain {
				ac, e := s.SaveAccount(ctx, store.Account{Name: name, Provider: name, Config: map[string]string{}}, true)
				if e != nil {
					t.Fatal(e)
				}
				d, e := s.AddDomain(ctx, store.Domain{AccountID: ac.ID, ProviderDomainID: ac.ID, ASCIIName: "example.test", Name: "example.test"})
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() {
					for _, stmt := range []string{"DELETE FROM zone_snapshot_refs WHERE snapshot_id IN (SELECT id FROM zone_snapshots WHERE domain_id=?)", "DELETE FROM dns_plans WHERE target_domain_id=?", "DELETE FROM zone_snapshots WHERE domain_id=?", "DELETE FROM zone_snapshot_payloads WHERE domain_id=?", "DELETE FROM audit_events WHERE domain_id=?", "DELETE FROM domains WHERE id=?"} {
						if _, e := s.DB.Exec(stmt, d.ID); e != nil {
							t.Error(e)
						}
					}
					s.DB.Exec("DELETE FROM provider_accounts WHERE id=?", ac.ID)
				})
				return d
			}
			from, to := register("cloudflare"), register("dnspod")
			if _, err := s.DB.Exec(`INSERT INTO domain_grants(user_id,domain_id,permissions) VALUES(?,?,'["dns:read"]'),(?,?,'["dns:read","dns:write"]')`, u.ID, from.ID, u.ID, to.ID); err != nil {
				t.Fatal(err)
			}
			src, dst := dnsfixture.Pair()
			target := &planRecoveryProvider{Provider: dst, failAt: 2, loseReply: loseReply}
			a.DNSFactory = func(provider string, _ map[string]string, id, name string) (dns.Provider, error) {
				if provider == from.Provider && id == from.ProviderDomainID {
					return src, nil
				}
				if provider == to.Provider && id == to.ProviderDomainID {
					return target, nil
				}
				return nil, store.ErrForbidden
			}
			direction := from.AccountID + "/" + from.ID + ">" + to.AccountID + "/" + to.ID
			t.Setenv("DNS_PLAN_CREATE_ALLOW", direction)
			runner := automation.Runner{Store: s, DNSFactory: a.DNSFactory}
			execute := func(id, want string) {
				t.Helper()
				j, e := s.ClaimJob(ctx, "plan-recovery", time.Minute)
				if e != nil || j.ID != id {
					t.Fatalf("claim %s: %s %v", id, j.ID, e)
				}
				result, e := runner.Handlers()[j.Kind](ctx, j)
				var partial *automation.PartialError
				if want == "succeeded" && e != nil || want == "partial" && !errors.As(e, &partial) {
					t.Fatalf("%s want %s got %v result %v", j.Kind, want, e, result)
				}
				if e = s.CompleteJob(ctx, j, want, result, "", "", time.Time{}); e != nil {
					t.Fatal(e)
				}
			}
			preview, e := automation.QueueDNSPlan(ctx, s, actor, automation.DNSPlanRequest{SourceDomainID: from.ID, TargetDomainID: to.ID})
			if e != nil {
				t.Fatal(e)
			}
			execute(preview.JobID, "succeeded")
			q := automation.DNSPlanApply{IdempotencyKey: preview.PlanID, Confirm: true, RiskConfirmation: "transient"}
			if e = s.DB.QueryRow("SELECT version FROM dns_plans WHERE id=?", preview.PlanID).Scan(&q.Version); e != nil {
				t.Fatal(e)
			}
			for _, r := range []dns.Record{{Name: "api", Type: "AAAA"}, {Name: "static", Type: "CNAME"}} {
				key, e := zoneplan.GroupKey(r, "example.test", "dnspod")
				if e != nil {
					t.Fatal(e)
				}
				q.Keys = append(q.Keys, key)
			}
			first, e := automation.SubmitDNSPlan(ctx, s, actor, preview.PlanID, q, func(*database.Tx, automation.DNSPlanImpact) error { return nil })
			if e != nil {
				t.Fatal(e)
			}
			q.RiskConfirmation = ""
			again, e := automation.SubmitDNSPlan(ctx, s, actor, preview.PlanID, q, func(*database.Tx, automation.DNSPlanImpact) error { return errors.New("guard called on replay") })
			if e != nil || again != first {
				t.Fatal("idempotent retry", again, e)
			}
			execute(first.JobID, "partial")
			action := func(operation string, code int) {
				t.Helper()
				w := requestAPI(a, "POST", "/api/v1/jobs/"+first.JobID+"/"+operation, token, csrf, map[string]any{})
				if w.Code != code || strings.Contains(w.Body.String(), "transient") {
					t.Fatalf("%s: got %d want %d: %s", operation, w.Code, code, w.Body.String())
				}
			}
			t.Setenv("DNS_PLAN_CREATE_ALLOW", "")
			if loseReply {
				action("retry", 409)
				action("reconcile", 409)
				target.unavailable = false
				action("reconcile", 200)
				action("retry", 409)
				j, e := s.Job(ctx, first.JobID)
				if e != nil || j.State != "succeeded" || j.Completed != 2 || target.calls != 2 {
					t.Fatal("reconciliation changed remote or left stale summary", j.State, j.Completed, target.calls, e)
				}
				key, _ := zoneplan.GroupKey(dns.Record{Name: "static", Type: "CNAME"}, to.ASCIIName, to.Provider)
				row, e := dst.GetRecord(ctx, "5")
				if e != nil {
					t.Fatal(e)
				}
				if owned, e := automation.KnownDNSChange(ctx, s, to.ID, key, []dns.Record{row}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)); e != nil || owned {
					t.Fatal("lost receipt incorrectly attributed", e)
				}
			} else {
				action("retry", 403)
				t.Setenv("DNS_PLAN_CREATE_ALLOW", direction)
				action("retry", 202)
				execute(first.JobID, "succeeded")
				if target.calls != 3 {
					t.Fatalf("unexpected writes %d", target.calls)
				}
			}
			if src.Counts().Creates != 0 || src.Counts().Updates != 0 || src.Counts().Deletes != 0 || dst.Counts().Creates != 2 {
				t.Fatal("source write or duplicate create", src.Counts(), dst.Counts())
			}
			if _, e = s.DB.Exec("DELETE FROM domain_grants WHERE domain_id=? AND user_id=?", from.ID, u.ID); e != nil {
				t.Fatal(e)
			}
			action("retry", 403)
			action("reconcile", 403)
			for _, suffix := range []string{"", "/logs", "/events"} {
				w := requestAPI(a, "GET", "/api/v1/jobs/"+first.JobID+suffix, token, csrf, nil)
				if w.Code != 403 {
					t.Fatalf("revoked %s remains visible: %d", suffix, w.Code)
				}
			}
		})
	}
}

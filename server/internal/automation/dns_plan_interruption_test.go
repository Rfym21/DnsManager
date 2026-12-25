package automation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

type interruptedPlanProvider struct {
	dns.Provider
	stop context.CancelFunc
}

func (provider interruptedPlanProvider) CreateRecord(ctx context.Context, record dns.Record) (dns.Record, error) {
	receipt, err := provider.Provider.CreateRecord(ctx, record)
	provider.stop()
	return receipt, err
}

func TestDNSPlanWorkerInterruptedAfterCreate(t *testing.T) {
	for _, scenario := range []string{"matching", "changed"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newMigrationPair(t)
			view := fixture.compare()
			request := fixture.request(view, "create", 2)
			accepted := fixture.submit(view, request)
			first, err := fixture.s.ClaimJob(fixture.ctx, "interrupted-worker", time.Minute)
			if err != nil || first.ID != accepted.JobID {
				t.Fatal("initial claim", first.ID, err)
			}
			ctx, stop := context.WithCancel(fixture.ctx)
			defer stop()
			runner := Runner{Store: fixture.s, DNSFactory: func(provider string, _ map[string]string, remote, name string) (dns.Provider, error) {
				if provider == fixture.source.Provider && remote == fixture.source.ProviderDomainID && name == fixture.source.ASCIIName {
					return fixture.cf, nil
				}
				if provider == fixture.target.Provider && remote == fixture.target.ProviderDomainID && name == fixture.target.ASCIIName {
					return interruptedPlanProvider{fixture.pod, stop}, nil
				}
				return nil, store.ErrForbidden
			}}
			worker := Worker{Store: fixture.s, Lease: time.Minute, Handlers: runner.Handlers()}
			worker.execute(ctx, first)
			fixture.assertWrites(1, 0, 0)
			readItems := func() (planItem, planItem) {
				t.Helper()
				items, err := readPlanItems(fixture.ctx, fixture.s, view.ID)
				if err != nil || len(items) != 2 {
					t.Fatal("read intents", len(items), err)
				}
				return items[request.Keys[0]], items[request.Keys[1]]
			}
			intent, next := readItems()
			if intent.State != "unknown" || intent.Ack || intent.Receipt.ID != "" || len(intent.Observed) != 0 || next.State != "pending" {
				t.Fatal("expected one unacknowledged intent and one unsent change")
			}
			observed := fixture.targetRecord(intent.Desired.Name)
			want := "succeeded"
			if scenario == "changed" {
				observed.TTL++
				observed, err = fixture.pod.UpdateRecord(fixture.ctx, observed.ID, observed)
				if err != nil {
					t.Fatal(err)
				}
				want = "unknown"
			}
			if _, err = fixture.s.DB.Exec("UPDATE jobs SET lease_until=? WHERE id=? AND state='running'", time.Now().UTC().Add(-time.Minute), first.ID); err != nil {
				t.Fatal(err)
			}
			recovered := fixture.execute(first.ID, want)
			if recovered.FencingToken <= first.FencingToken || recovered.Attempt != first.Attempt+1 {
				t.Fatal("second worker did not reclaim the expired lease")
			}
			reviewed, remaining := readItems()
			if reviewed.Owned || reviewed.Ack || !equalPlanRows(reviewed.Observed, []dns.Record{observed}) {
				t.Fatal("recovery lost the observed record or asserted ownership without a receipt")
			}
			if scenario == "changed" {
				fixture.assertWrites(1, 1, 0)
				if reviewed.State != "unknown" || remaining.State != "pending" || !errors.Is(ValidateDNSPlanRetry(fixture.ctx, fixture.s, fixture.p, recovered), errPlanPending) {
					t.Fatal("ambiguous change did not stop subsequent writes and retries")
				}
				return
			}
			fixture.assertWrites(2, 0, 0)
			if reviewed.State != "success" || remaining.State != "success" || !remaining.Owned || recovered.Completed != 2 {
				t.Fatal("reclaimed worker did not finish only the unsent change")
			}
		})
	}
}

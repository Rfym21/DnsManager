package automation

import (
	"context"
	"errors"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"testing"
)

func planDomain(t *testing.T, s *store.Store, provider string) store.Domain {
	t.Helper()
	ctx := context.Background()
	a, err := s.SaveAccount(ctx, store.Account{Name: provider, Provider: provider, Config: map[string]string{}}, true)
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.AddDomain(ctx, store.Domain{AccountID: a.ID, ProviderDomainID: a.ID, Name: "example.test", ASCIIName: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.DB.Exec("DELETE FROM domains WHERE id=?", d.ID)
		s.DB.Exec("DELETE FROM provider_accounts WHERE id=?", a.ID)
	})
	return d
}

func TestDNSPlanAuthorization(t *testing.T) {
	s := workerStore(t)
	ctx := context.Background()
	p := store.Principal{User: workerUser(t, s)}
	from, to := planDomain(t, s, "cloudflare"), planDomain(t, s, "dnspod")
	if _, err := s.DB.Exec("UPDATE users SET role='user' WHERE id=?", p.User.ID); err != nil {
		t.Fatal(err)
	}
	p.User.Role = "user"
	if _, err := s.DB.Exec(`INSERT INTO domain_grants(user_id,domain_id,permissions) VALUES (?,?,'["dns:read"]'),(?,?,'["dns:read","dns:write"]')`, p.User.ID, from.ID, p.User.ID, to.ID); err != nil {
		t.Fatal(err)
	}
	check := func(p store.Principal, a, b string, write, want bool) {
		t.Helper()
		err := planAccess(ctx, s, p, a, b, "compare", write)
		if want && err != nil || !want && !errors.Is(err, store.ErrForbidden) {
			t.Fatalf("access write=%t want=%v err=%v", write, want, err)
		}
	}
	check(p, from.ID, to.ID, true, true)
	check(p, to.ID, from.ID, true, false)
	check(p, to.ID, from.ID, false, true)
	restricted := p
	restricted.DomainID = to.ID
	check(restricted, from.ID, to.ID, false, false)
	restricted = p
	restricted.Token = true
	restricted.Scopes = []string{"*"}
	check(restricted, from.ID, to.ID, true, false)
	if _, err := s.DB.Exec("DELETE FROM domain_grants WHERE domain_id=?", from.ID); err != nil {
		t.Fatal(err)
	}
	check(p, from.ID, to.ID, false, false)
}

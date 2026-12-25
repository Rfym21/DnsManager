package automation

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	certprovider "github.com/dns-manager/dnsmgr/server/internal/providers/cert"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

func TestAuditTemporaryChallenge(t *testing.T) {
	t.Run("powerdns", func(t *testing.T) { testTemporaryChallenge(t, 3600, powerDNSChallengeFixture) })
	t.Run("aws", func(t *testing.T) { testTemporaryChallenge(t, 30, route53ChallengeFixture) })
}

func testTemporaryChallenge(t *testing.T, ttl int, fixture func(*testing.T, string, string, int) dns.Provider) {
	t.Setenv("TEST_DATABASE_DSN", "")
	t.Setenv("TEST_DATABASE_DSN_FILE", "")
	ctx := context.Background()
	s, u, d, _, r := runtimeFixture(t)
	o := runtimeObject(t, s, u, d, "certificates", map[string]string{})
	j := runtimeJob(t, s, u, o)
	host := "_acme-challenge." + d.ASCIIName
	p := fixture(t, d.ASCIIName, host, ttl)
	r.DNSFactory = func(string, map[string]string, string, string) (dns.Provider, error) { return p, nil }
	r.LookupCNAME = func(_ context.Context, name string) (string, error) { return name, nil }
	callback := &challengeDNS{runner: r, job: j}
	challenge := certprovider.Challenge{Domain: d.ASCIIName, Name: host, Type: "TXT", Value: "additional"}
	receipt, err := callback.Present(ctx, challenge)
	if err != nil {
		t.Fatal(err)
	}
	page, err := p.ListRecords(ctx, dns.ListOptions{})
	if err != nil || len(page.Rows) != 2 || page.Rows[0].TTL != ttl || page.Rows[1].TTL != ttl {
		t.Fatalf("temporary value changed RRset TTL: %+v, err=%v", page.Rows, err)
	}
	challenge.Receipt = receipt
	if err = callback.Cleanup(ctx, challenge); err != nil {
		t.Fatal(err)
	}
	page, err = p.ListRecords(ctx, dns.ListOptions{})
	if err != nil || len(page.Rows) != 1 || page.Rows[0].TTL != ttl || page.Rows[0].Value != "original" {
		t.Fatalf("cleanup changed existing TXT: %+v, err=%v", page.Rows, err)
	}
}

func powerDNSChallengeFixture(t *testing.T, zone, host string, ttl int) dns.Provider {
	var mu sync.Mutex
	sets := []map[string]any{{"name": host + ".", "type": "TXT", "ttl": ttl, "records": []map[string]any{{"content": "\"original\"", "disabled": false}}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if req.Method == "PATCH" {
			var body struct {
				Sets []map[string]any `json:"rrsets"`
			}
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			sets = body.Sets
			w.WriteHeader(204)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"rrsets": sets})
	}))
	t.Cleanup(srv.Close)
	p, e := dns.NewWithOptions("powerdns", dns.Config{"apikey": t.Name(), "url": srv.URL}, zone+".", zone, dns.FactoryOptions{Client: srv.Client(), Endpoint: srv.URL})
	if e != nil {
		t.Fatal(e)
	}
	return p
}

func route53ChallengeFixture(t *testing.T, zone, host string, ttl int) dns.Provider {
	type rrset struct {
		Name, Type string
		TTL        int
		Values     []string `xml:"ResourceRecords>ResourceRecord>Value"`
	}
	var mu sync.Mutex
	set := rrset{Name: host + ".", Type: "TXT", TTL: ttl, Values: []string{"\"original\""}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		if req.Method == http.MethodPost {
			var change struct {
				Set rrset `xml:"ChangeBatch>Changes>Change>ResourceRecordSet"`
			}
			if err := xml.NewDecoder(req.Body).Decode(&change); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			set = change.Set
			fmt.Fprint(w, "<ChangeResourceRecordSetsResponse/>")
			return
		}
		type ListResourceRecordSetsResponse struct {
			Set rrset `xml:"ResourceRecordSets>ResourceRecordSet"`
		}
		if err := xml.NewEncoder(w).Encode(ListResourceRecordSetsResponse{Set: set}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	p, err := dns.NewWithOptions("aws", dns.Config{"AccessKeyId": t.Name(), "SecretAccessKey": t.Name()}, "Z1", zone, dns.FactoryOptions{Client: srv.Client(), Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

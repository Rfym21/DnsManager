package automation

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
	mdns "github.com/miekg/dns"
)

func TestHistoryPublicMXPropagationAndExpectedDifferences(t *testing.T) {
	var calls atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		req := new(mdns.Msg)
		body, err := io.ReadAll(r.Body)
		if err != nil || req.Unpack(body) != nil || len(req.Question) != 1 || req.Question[0].Qtype != mdns.TypeMX || req.Question[0].Name != "example.test." || r.Method != "POST" || r.Header.Get("Content-Type") != "application/dns-message" {
			t.Error("invalid DoH wire request")
			w.WriteHeader(400)
			return
		}
		msg := new(mdns.Msg).SetReply(req)
		rr, err := mdns.NewRR("example.test. 60 IN MX 10 mx.example.test.")
		if err != nil {
			t.Error(err)
			return
		}
		msg.Answer = []mdns.RR{rr}
		if calls.Load() == 4 {
			msg.Truncated = true
		}
		wire, _ := msg.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(wire)
	}))
	defer endpoint.Close()
	p := 10
	before := dns.Record{Type: "MX", Name: "@", TTL: 300, Enabled: true, Value: "mx.example.test", Priority: &p}
	after := before
	after.Value = "other.example.test"
	group := zoneplan.DiffGroup{Name: "example.test", Type: "MX", Source: []dns.Record{before}, Target: []dns.Record{after}, Line: "default"}
	resolver := historyResolver{client: endpoint.Client(), endpoint: endpoint.URL}
	check := func(want string, age time.Duration) {
		t.Helper()
		if got := resolver.observe(context.Background(), group, age); got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	}
	check("pending", time.Second)
	check("mismatch", 10*time.Minute)
	group.Target[0] = before
	check("matched", 0)
	check("error", time.Second)
	group.Target[0].Proxied = true
	check("expected", time.Hour)
	group.Target[0].Proxied = false
	group.Line = "regional"
	check("expected", time.Hour)
	if calls.Load() != 4 {
		t.Fatalf("unexpected network calls: %d", calls.Load())
	}
}

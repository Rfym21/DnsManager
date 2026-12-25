package zoneplan

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

func view(kind string, rows ...dns.Record) Snapshot {
	return Snapshot{Provider: kind, Zone: "example.test", Records: rows}
}
func row(name, typ, value string) dns.Record {
	return dns.Record{Name: name, Type: typ, Value: value, Line: "default", TTL: 300, Enabled: true}
}
func one(t *testing.T, a, b Snapshot, kind string) DiffGroup {
	t.Helper()
	groups, err := Compare(a, b)
	if err != nil || len(groups) != 1 || groups[0].Kind != kind {
		t.Fatalf("want %s, got %v %v", kind, groups, err)
	}
	return groups[0]
}
func TestZonePlanCanonicalOwnerAndValues(t *testing.T) {
	for _, pair := range [][2]string{{"@", "example.test"}, {"", "example.test"}, {"ExAmPle.TEST.", "example.test"}, {"www", "www.example.test"}, {"*.例子", "*.xn--fsqu00a.example.test"}, {"_ACME-Challenge.WWW", "_acme-challenge.www.example.test"}} {
		got, err := CanonicalOwner(pair[0], "EXAMPLE.TEST.")
		if err != nil || got != pair[1] {
			t.Fatal(pair, got, err)
		}
	}
	for _, name := range []string{"elsewhere.test.", "not..valid", "www.*", "*.*", "name\\x00", " api"} {
		if _, err := CanonicalOwner(name, "example.test"); err == nil {
			t.Fatal(name)
		}
	}
	for _, tc := range []struct{ typ, value, remote, kind string }{
		{"A", "192.0.2.10", "192.0.2.10", "same"}, {"AAAA", "2001:0db8::0010", "2001:db8::10", "same"},
		{"CNAME", "WWW.例子.test.", "www.xn--fsqu00a.test", "same"}, {"TXT", "  token  ", "token", "conflict"}, {"TXT", "  token  ", "  token  ", "same"},
		{"SRV", "10 20 443 HOST.Example.test.", "10 20 443 host.example.test", "same"},
	} {
		r := row("例子", strings.ToLower(tc.typ), tc.value)
		r.ID = "source"
		r.Version = "old"
		r.Line = "0"
		dst := row("xn--fsqu00a.EXAMPLE.test.", tc.typ, tc.remote)
		dst.ID = "target"
		dst.Version = "new"
		g := one(t, view("cloudflare", r), view("dnspod", dst), tc.kind)
		key, err := GroupKey(dst, "example.test", "dnspod")
		if err != nil || g.Key != key || len(key) != 64 || g.Source[0].Value != tc.value {
			t.Fatal(g, err)
		}
	}
	a := view("dnspod")
	b := view("cloudflare")
	b.Zone = "different.test"
	if _, err := Compare(a, b); err == nil {
		t.Fatal("cross-zone comparison accepted")
	}
	b.Zone = a.Zone
	b.Status = "incomplete"
	if _, err := Compare(a, b); err == nil {
		t.Fatal("partial snapshot accepted")
	}
}

func TestZonePlanGroupsAndMXPreferences(t *testing.T) {
	a := row("@", "MX", "one.example.test")
	a.Priority = new(10)
	b := row("@", "MX", "two.example.test")
	b.Priority = new(20)
	set := a
	set.Values = []string{a.Value, b.Value}
	set.Line = "default_view"
	set.Metadata = json.RawMessage(`{"records":["10 one.example.test.","20 TWO.example.test."]}`)
	group := one(t, view("huawei", set), view("dnspod", b, a), "same")
	if len(group.Target) != 2 || len(group.Source[0].Values) != 2 || !reflect.DeepEqual(group.Source[0], set) {
		t.Fatal(group)
	}
	changed := set
	changed.Metadata = json.RawMessage(`{"records":["10 one.example.test.","30 two.example.test."]}`)
	one(t, view("huawei", set), view("huawei", changed), "unsupported")
	one(t, view("dnspod", a, b), view("cloudflare", b, a), "same")
	one(t, view("dnspod", a, b, a), view("cloudflare", b, a), "conflict")
	changed = a
	changed.Priority = new(0)
	one(t, view("dnspod", a, b), view("cloudflare", b, changed), "conflict")
	if _, err := ForTarget(set, view("huawei"), view("dnspod")); err == nil {
		t.Fatal("mixed preference loss")
	}
}

func TestZonePlanUnsupportedAttributes(t *testing.T) {
	orig := row("api", "A", "192.0.2.1")
	for _, tc := range []struct {
		a, b   string
		edit   func(*dns.Record)
		reason string
	}{
		{"dnspod", "cloudflare", func(r *dns.Record) { r.Line = "10=1" }, "线路"},
		{"cloudflare", "dnspod", func(r *dns.Record) { r.Line = "1" }, "代理"},
		{"cloudflare", "dnspod", func(r *dns.Record) { r.Proxied = true }, "代理"},
		{"cloudflare", "dnspod", func(r *dns.Record) { r.TTL = 1 }, "自动 TTL"},
		{"dnspod", "dynadot", func(*dns.Record) {}, "区域共享 TTL"},
		{"dnspod", "dynadot", func(r *dns.Record) { r.Enabled = false }, "停用"},
		{"dnspod", "cloudflare", func(r *dns.Record) { r.Weight = new(2) }, "权重"},
		{"dnspod", "cloudflare", func(r *dns.Record) { r.Metadata = json.RawMessage(`{"set_identifier":"north"}`) }, "路由"},
	} {
		r := orig
		tc.edit(&r)
		a, b := view(tc.a, r), view(tc.b)
		g := one(t, a, b, "unsupported")
		if !strings.Contains(strings.Join(g.Reasons, ","), tc.reason) {
			t.Fatal(g.Reasons)
		}
		if _, err := ForTarget(r, a, b); err == nil {
			t.Fatal("lossy mapping", tc.reason)
		}
		one(t, a, a, "same")
	}
	disabled := orig
	disabled.Enabled = false
	converted, err := ForTarget(disabled, view("dnspod"), view("cloudflare"))
	if err != nil || converted.Enabled {
		t.Fatal("enabled changed", err)
	}
	one(t, view("dnspod", disabled), view("cloudflare", orig), "conflict")
	copy := orig
	copy.TTL = 60
	one(t, view("dnspod", orig), view("cloudflare", copy), "conflict")
	a := orig
	b := orig
	a.Metadata = json.RawMessage(`{"SetIdentifier":"a"}`)
	b.Metadata = json.RawMessage(`{"SetIdentifier":"b"}`)
	groups, err := Compare(view("aws", a, b), view("aws", b, a))
	if err != nil || len(groups) != 2 || groups[0].Route == groups[1].Route {
		t.Fatal(groups, err)
	}
}

func TestZonePlanSystemRecordsAndCNAME(t *testing.T) {
	a := view("dnspod", row("@", "SOA", "test"), row("@", "NS", "ns.example.test"), row("sub", "NS", "ns.example.test"), row("www", "CNAME", "target.example.test"))
	b := view("cloudflare", row("www", "A", "192.0.2.1"))
	groups, err := Compare(a, b)
	if err != nil || len(groups) != 3 {
		t.Fatal(groups, err)
	}
	for _, g := range groups {
		if g.Type == "CNAME" && g.Kind != "conflict" {
			t.Fatal("would create CNAME over A")
		}
	}
	groups, err = CompareHistory(a, b)
	if err != nil || len(groups) != 5 {
		t.Fatal(groups, err)
	}
}

func TestZonePlanTargetLeavesSourceUnchanged(t *testing.T) {
	r := row("Api.EXAMPLE.TEST.", "CNAME", "Www.例子.test.")
	r.Values = []string{r.Value}
	r.ID = "1"
	r.Version = "old"
	candidate, err := ForTarget(r, view("cloudflare"), view("dnspod"))
	if err != nil || candidate.Name != "api" || candidate.Value != "www.xn--fsqu00a.test" || candidate.ID != "" || candidate.Version != "" || r.Values[0] != "Www.例子.test." {
		t.Fatal(candidate, err)
	}
	txt := row("_token", "TXT", "  preserve  ")
	candidate, err = ForTarget(txt, view("cloudflare"), view("dnspod"))
	if err != nil || candidate.Value != txt.Value {
		t.Fatal(err)
	}
}

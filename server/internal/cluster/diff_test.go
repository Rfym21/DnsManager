package cluster

import (
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

func TestClusterNoTakeover(t *testing.T) {
	p := Policy{ID: "p", Endpoint: "https://one.test", Namespace: "apps", Zone: "example.test", Suffix: "example.test"}
	source := Entry{Diff: Diff{Name: "api.example.test", Type: "A", UID: "u1", Ingress: "app", Desired: []string{"192.0.2.1"}}}
	current := dns.Record{ID: "1", Name: "api", Type: "A", Value: "192.0.2.1", TTL: 600, Line: "0", Enabled: true, Version: "rev-1"}
	owner := binding(p, source, current)
	for _, tc := range []struct {
		name    string
		owner   *ownership
		source  *Entry
		records []dns.Record
		want    string
	}{
		{"new", nil, &source, nil, "create"},
		{"manual identical", nil, &source, []dns.Record{current}, "conflict"},
		{"manual sibling", nil, &source, []dns.Record{{ID: "2", Name: "api", Type: "AAAA", Value: "2001:db8::2", TTL: 600, Enabled: true}}, "conflict"},
		{"same", &owner, &source, []dns.Record{current}, "same"},
		{"manual removal", &owner, &source, nil, "conflict"},
		{"deleted source", &owner, nil, []dns.Record{current}, "review"},
		{"other policy", &owner, &source, []dns.Record{current}, "conflict"},
		{"other cluster", &owner, &source, []dns.Record{current}, "conflict"},
		{"uid changed", &owner, &source, []dns.Record{current}, "conflict"},
		{"manual edit", &owner, &source, []dns.Record{current}, "conflict"},
		{"record recreated", &owner, &source, []dns.Record{current}, "conflict"},
		{"external TXT", nil, &source, []dns.Record{{ID: "3", Name: "a-api", Type: "TXT", Value: "secret", Enabled: true}}, "conflict"},
		{"custom external TXT", nil, &source, []dns.Record{{ID: "3", Name: "_registry-api", Type: "TXT", Value: "heritage=external-dns,external-dns/resource=ingress/apps/app", Enabled: true}}, "conflict"},
		{"TXT same name", nil, &source, []dns.Record{{ID: "3", Name: "api", Type: "TXT", Value: "secret", Enabled: true}}, "conflict"},
		{"own update", &owner, &source, []dns.Record{current}, "update"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owners := map[string]ownership{}
			if tc.owner != nil {
				o := *tc.owner
				switch tc.name {
				case "other policy":
					o.PolicyID = "p2"
				case "other cluster":
					o.Endpoint = "https://two.test"
				case "uid changed":
					o.UID = "u2"
				case "manual edit":
					tc.records[0].Value = "192.0.2.2"
				case "record recreated":
					tc.records[0].ID = "replaced"
				}
				owners[group(o.Name, o.Type)] = o
			}
			var desired []Entry
			if tc.source != nil {
				row := *tc.source
				if tc.name == "own update" {
					row.Desired = []string{"192.0.2.10"}
				}
				desired = []Entry{row}
			}
			rows, err := compare(p, "cloudflare", desired, tc.records, owners)
			if err != nil || len(rows) != 1 || rows[0].Kind != tc.want {
				t.Fatalf("%s: %+v %v", tc.want, rows, err)
			}
			if tc.want == "conflict" || tc.want == "review" {
				if len(Candidates(rows)) != 0 {
					t.Fatal("unsafe write")
				}
			}
		})
	}
}

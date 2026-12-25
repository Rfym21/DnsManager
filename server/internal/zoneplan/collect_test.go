package zoneplan

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan/dnsfixture"
)

func TestZonePlanSample(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	for _, reverse := range []bool{false, true} {
		a, b := dnsfixture.Pair()
		if reverse {
			a, b = b, a
		}
		left := addDomain(t, s, a.Descriptor().ID)
		right := addDomain(t, s, b.Descriptor().ID)
		inspect := func() (Snapshot, Snapshot, []DiffGroup, map[string]int) {
			t.Helper()
			source, err := Capture(ctx, s, left, a, "plan")
			if err != nil {
				t.Fatal(err)
			}
			target, err := Capture(ctx, s, right, b, "plan")
			if err != nil {
				t.Fatal(err)
			}
			groups, err := Compare(source, target)
			if err != nil || len(groups) != 6 {
				t.Fatal(len(groups), err)
			}
			counts := map[string]int{}
			for _, g := range groups {
				counts[g.Kind]++
			}
			return source, target, groups, counts
		}
		source, target, groups, counts := inspect()
		_, _, again, _ := inspect()
		expected := map[string]int{"same": 1, "add": 2, "conflict": 1, "target_only": 1, "unsupported": 1}
		if reverse {
			expected = map[string]int{"same": 1, "add": 1, "conflict": 1, "target_only": 3}
		}
		if !maps.Equal(counts, expected) || !reflect.DeepEqual(groups, again) {
			t.Fatalf("unstable comparison: reverse=%v counts=%v", reverse, counts)
		}
		if a.Counts() != (dnsfixture.Counts{Reads: 4}) || b.Counts() != a.Counts() {
			t.Fatal(a.Counts(), b.Counts())
		}
		t.Logf("reverse=%v groups=%v source=%+v target=%+v", reverse, counts, a.Counts(), b.Counts())
		if reverse {
			continue
		}
		for _, group := range groups {
			if group.Kind != "add" {
				continue
			}
			r, err := ForTarget(group.Source[0], source, target)
			if err != nil || r.ID != "" || r.Version != "" || r.Line != "0" {
				t.Fatal(err, r.Name)
			}
			if _, err = b.CreateRecord(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			_, _, _, counts = inspect()
			if !maps.Equal(counts, map[string]int{"same": 3, "conflict": 1, "target_only": 1, "unsupported": 1}) {
				t.Fatal(counts)
			}
		}
		if b.Counts() != (dnsfixture.Counts{Reads: 8, Creates: 2}) {
			t.Fatal(b.Counts())
		}
	}
}

func TestZonePlanPageBoundaries(t *testing.T) {
	d := store.Domain{Provider: "cloudflare", ASCIIName: "example.test"}
	for _, n := range []int{0, 1, 99, 100, 101, 1001, 10001} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			p := dnsfixture.New(d.Provider, dnsfixture.Records(n))
			rows, err := Read(t.Context(), d, p)
			if err != nil || len(rows) != n || p.Counts() != (dnsfixture.Counts{Reads: 2 * max(1, (n+99)/100)}) {
				t.Fatal(len(rows), err, p.Counts())
			}
			ids := map[string]bool{}
			for _, r := range rows {
				ids[r.ID] = true
			}
			for i := range n {
				if !ids[fmt.Sprint(i+1)] {
					t.Fatal("missing row", i)
				}
			}
			if n == 10001 {
				source := Snapshot{Provider: d.Provider, Zone: d.ASCIIName, Records: rows}
				target := Snapshot{Provider: "dnspod", Zone: d.ASCIIName}
				groups, err := Compare(source, target)
				if err != nil || len(groups) != n {
					t.Fatal(len(groups), err)
				}
			}
		})
	}
}

func TestZonePlanRejectsIncompleteScans(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	d := addDomain(t, s, "cloudflare")
	original, err := Save(ctx, s, d, dnsfixture.Records(2), "manual")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"empty", "missing-page", "duplicate", "short", "changed-total", "same-count", "rate-limit", "timeout", "unknown-id", "missing-first"} {
		t.Run(name, func(t *testing.T) {
			p := dnsfixture.New(d.Provider, dnsfixture.Records(1001))
			p.Fault = func(call int, o dns.ListOptions, page *dns.RecordPage) error {
				switch name {
				case "empty":
					page.Rows = nil
					page.Total = 0
				case "missing-page":
					if o.Page == 5 {
						page.Rows = nil
					}
				case "duplicate":
					if o.Page == 2 {
						page.Rows[0].ID = "1"
					}
				case "short":
					page.Rows = page.Rows[:99]
				case "changed-total":
					if o.Page == 2 {
						page.Total++
					}
				case "same-count":
					if call == 12 {
						page.Rows[0].Value = "192.0.2.253"
					}
				case "rate-limit":
					return &dns.RemoteError{Status: 429, Message: "private-record-value"}
				case "timeout":
					return context.DeadlineExceeded
				case "unknown-id":
					page.Rows[0].ID = ""
				case "missing-first":
					page.Rows = nil
				}
				return nil
			}
			snap, err := Capture(ctx, s, d, p, "scheduled")
			if !errors.Is(err, ErrIncomplete) || strings.Contains(err.Error(), "private-record-value") || snap.Status != "incomplete" || len(snap.Records) != 0 {
				t.Fatalf("unsafe partial result: %v %s", err, snap.Status)
			}
			if _, err := Load(ctx, s, d.ID, snap.ID); err == nil {
				t.Fatal("partial result is readable")
			}
			current, err := Latest(ctx, s, d.ID)
			if err != nil || current.ID != original.ID {
				t.Fatal(current.ID, err)
			}
			counts := p.Counts()
			if counts.Creates+counts.Updates+counts.Deletes+counts.Retries != 0 {
				t.Fatal(counts)
			}
		})
	}
}

type versionProvider struct {
	*dnsfixture.Provider
	versions []string
}

func (p *versionProvider) ZoneVersion(context.Context) (string, error) {
	v := p.versions[0]
	p.versions = p.versions[1:]
	return v, nil
}

func TestZonePlanScanVersionsAndOrder(t *testing.T) {
	d := store.Domain{Provider: "dnspod", ASCIIName: "example.test"}
	p := &versionProvider{Provider: dnsfixture.New(d.Provider, dnsfixture.Records(10)), versions: []string{"1", "1", "1", "2"}}
	p.Fault = func(call int, _ dns.ListOptions, page *dns.RecordPage) error {
		if call%2 == 0 {
			slices.Reverse(page.Rows)
		}
		return nil
	}
	if _, err := Read(t.Context(), d, p); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(t.Context(), d, p); !errors.Is(err, ErrIncomplete) {
		t.Fatal(err)
	}
}

func TestZonePlanAdapterPages(t *testing.T) {
	cases := []struct{ kind, body, malformed string }{
		{"cloudflare", `{"success":true,"result_info":{"total_count":1,"page":1,"count":1},"result":[{"id":"1","name":"api.example.test","type":"A","content":"192.0.2.1","ttl":300}]}`, `{"success":true,"result":[]}`},
		{"dnspod", `{"Response":{"RecordCountInfo":{"TotalCount":1},"RecordList":[{"RecordId":1,"Name":"api","Type":"A","Value":"192.0.2.1","TTL":300,"Status":"ENABLE"}]}}`, `{"Response":{"RecordCountInfo":{"TotalCount":0}}}`},
		{"aliyun", `{"TotalCount":1,"DomainRecords":{"Record":[{"RecordId":"1","RR":"api","Type":"A","Value":"192.0.2.1","TTL":300,"Status":"ENABLE"}]}}`, `{"TotalCount":"unknown","DomainRecords":{"Record":[]}}`},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			var reads, writes atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				action := r.Header.Get("X-TC-Action")
				if tc.kind == "aliyun" {
					action = r.FormValue("Action")
				}
				if tc.kind == "cloudflare" && r.Method != "GET" || tc.kind != "cloudflare" && !strings.HasPrefix(action, "Describe") {
					writes.Add(1)
				}
				w.Header().Set("Content-Type", "application/json")
				if reads.Add(1) <= 2 {
					fmt.Fprint(w, tc.body)
				} else {
					fmt.Fprint(w, tc.malformed)
				}
			}))
			defer server.Close()
			cfg := dns.Config{"api_token": "test", "SecretId": "test", "SecretKey": "test", "AccessKeyId": "test", "AccessKeySecret": "test"}
			d := store.Domain{Provider: tc.kind, ASCIIName: "example.test"}
			p, err := dns.NewWithOptions(d.Provider, cfg, "zone", d.ASCIIName, dns.FactoryOptions{Client: server.Client(), Endpoint: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			rows, err := Read(t.Context(), d, p)
			if err != nil || len(rows) != 1 || rows[0].Name != "api" {
				t.Fatal(len(rows), err)
			}
			if _, err = Read(t.Context(), d, p); !errors.Is(err, ErrIncomplete) {
				t.Fatal(err)
			}
			if reads.Load() != 3 || writes.Load() != 0 {
				t.Fatal(reads.Load(), writes.Load())
			}
		})
	}
}

func TestZonePlanRoute53Completeness(t *testing.T) {
	const valid = `<Name>api.example.test.</Name><Type>A</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.2</Value></ResourceRecord></ResourceRecords>`
	for _, mode := range []string{"ordinary", "alias", "policy", "cursor-cycle", "unknown-end"} {
		t.Run(mode, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				count := requests.Add(1)
				record := valid
				tail := "<IsTruncated>false</IsTruncated>"
				switch mode {
				case "alias":
					record += `<AliasTarget><DNSName>alias.example.test.</DNSName></AliasTarget>`
				case "policy":
					record += `<SetIdentifier>east</SetIdentifier>`
				case "cursor-cycle":
					tail = fmt.Sprintf(`<IsTruncated>true</IsTruncated><NextRecordName>n%d</NextRecordName><NextRecordType>A</NextRecordType>`, count%2)
				case "unknown-end":
					tail = ""
				}
				fmt.Fprintf(w, `<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet>%s</ResourceRecordSet></ResourceRecordSets>%s</ListResourceRecordSetsResponse>`, record, tail)
			}))
			defer server.Close()
			d := store.Domain{Provider: "aws", ASCIIName: "example.test"}
			p, err := dns.NewWithOptions("aws", dns.Config{"AccessKeyId": "test", "SecretAccessKey": "test"}, "zone", d.ASCIIName, dns.FactoryOptions{Client: server.Client(), Endpoint: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			rows, err := Read(t.Context(), d, p)
			if mode == "ordinary" {
				if err != nil || len(rows) != 1 || requests.Load() != 2 {
					t.Fatal(len(rows), err)
				}
				return
			}
			if !errors.Is(err, ErrIncomplete) || rows != nil || requests.Load() > 3 {
				t.Fatal(err, requests.Load())
			}
		})
	}
}

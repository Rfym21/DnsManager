package dns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestDynadotDomainAndRecordRoundTrip(t *testing.T) {
	ctx := context.Background()
	const domain = "xn--fsqu00a.example"
	var settings = map[string]any{
		"Type": "Dynadot DNS", "TTL": "600",
		"MainDomains": []map[string]string{{"RecordType": "email", "Value": "relay@example.invalid", "Alias": "admin"}, {"RecordType": "mx", "Value": "MAIL.example.invalid.", "Distance": "10"}},
		"SubDomains":  map[string]string{"Subhost": "go", "RecordType": "forward", "Value": "https://example.invalid/before", "ForwardType": "2"},
	}
	var writes []url.Values
	p := fixtureProvider(t, "dynadot", Config{"apikey": "mock-dynadot-key"}, domain, "例子.example", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != "GET" || r.URL.Path != "/api3.json" || q.Get("key") != "mock-dynadot-key" {
			t.Error("unexpected Dynadot request")
			w.WriteHeader(400)
			return
		}
		command := q.Get("command")
		if command != "list_domain" && q.Get("domain") != domain {
			t.Error("incorrect domain", q.Get("domain"))
		}
		switch command {
		case "list_domain":
			fmt.Fprint(w, `{"ListDomainInfoResponse":{"ResponseCode":"0","Status":"success","MainDomains":[{"Name":"例子.example"},{"Name":"one.example"},{"Name":"two.example"}]}}`)
		case "get_dns":
			_ = json.NewEncoder(w).Encode(map[string]any{"GetDnsResponse": map[string]any{"ResponseCode": 0, "GetDns": map[string]any{"NameServerSettings": settings}}})
		case "set_dns2":
			writes = append(writes, q)
			settings["TTL"] = q.Get("ttl")
			for _, scope := range []string{"main", "sub"} {
				records := []map[string]string{}
				for i := 0; ; i++ {
					n, prefix := strconv.Itoa(i), scope+"_record"
					typ := q.Get(prefix + "_type" + n)
					if typ == "" {
						break
					}
					records = append(records, map[string]string{"RecordType": typ, "Value": q.Get(prefix + n), "Value2": q.Get(prefix + "x" + n), "Subhost": q.Get("subdomain" + n)})
				}
				field := "MainDomains"
				if scope == "sub" {
					field = "SubDomains"
				}
				settings[field] = records
			}
			fmt.Fprint(w, `{"SetDnsResponse":{"ResponseCode":0,"Status":"success"}}`)
		default:
			t.Error("unexpected Dynadot command")
			w.WriteHeader(400)
		}
	})
	if err := p.Validate(ctx); err != nil {
		t.Fatal(err)
	}
	domains, err := p.ListDomains(ctx, ListOptions{Keyword: domain, Page: 1, PageSize: 1})
	if err != nil || domains.Total != 1 || len(domains.Rows) != 1 || domains.Rows[0].ID != domain {
		t.Fatal(domains, err)
	}
	domains, err = p.ListDomains(ctx, ListOptions{Page: 2, PageSize: 2})
	if err != nil || domains.Total != 3 || len(domains.Rows) != 1 || domains.Rows[0].ID != "two.example" {
		t.Fatal(domains, err)
	}
	records, err := p.ListRecords(ctx, ListOptions{Page: 2, PageSize: 1})
	if err != nil || records.Total != 2 || len(records.Rows) != 1 || records.Rows[0].Type != "REDIRECT_URL" {
		t.Fatal(records, err)
	}
	redirect := records.Rows[0]
	redirect.Value = "https://example.invalid/after?a=1&b=2"
	redirect.Version = RecordVersion(records.Rows[0])
	updatedRedirect, err := p.UpdateRecord(ctx, redirect.ID, redirect)
	if err != nil || updatedRedirect.ID == redirect.ID || writes[0].Get("sub_recordx0") != "2" {
		t.Fatal(updatedRedirect, err)
	}
	original := Record{Name: "_acme-challenge", Type: "TXT", Value: "  " + strings.Repeat("v+", 150) + "=  ", TTL: 1, Enabled: true}
	created, err := p.CreateRecord(ctx, original)
	if err != nil || len(created.ID) != 64 || created.TTL != 600 {
		t.Fatal(created, err)
	}
	if _, ok, err := ObserveMutation(ctx, p, "create", original); err != nil || !ok {
		t.Fatal(ok, err)
	}
	got, err := p.GetRecord(ctx, created.ID)
	if err != nil || got.Value != original.Value {
		t.Fatal(got, err)
	}
	if _, err := p.CreateRecord(ctx, original); !errors.Is(err, ErrConflict) {
		t.Fatal("duplicate not rejected", err)
	}
	replacement := Record{Name: "@", Type: "AAAA", Value: "2001:0db8::1", TTL: 900, Enabled: true, Version: RecordVersion(got)}
	updated, err := p.UpdateRecord(ctx, created.ID, replacement)
	if err != nil || updated.ID == created.ID || updated.Value != "2001:db8::1" || updated.TTL != 900 {
		t.Fatal(updated, err)
	}
	if _, err = p.GetRecord(ctx, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("stale ID still active", err)
	}
	if err = p.DeleteRecord(ctx, updated.ID); err != nil {
		t.Fatal(err)
	}
	if len(writes) != 4 {
		t.Fatal("unexpected number of writes", len(writes))
	}
	for _, q := range writes {
		if q.Get("main_record_type0") != "email" || q.Get("main_record0") != "relay@example.invalid" || q.Get("main_recordx0") != "admin" || q.Get("main_record_type1") != "mx" || q.Get("main_recordx1") != "10" {
			t.Fatal("unrelated records lost")
		}
	}
	if q := writes[len(writes)-1]; q.Get("ttl") != "900" || q.Has("main_record_type2") {
		t.Fatal("delete rewrote unrelated TTL or retained the record")
	}
}

func TestDynadotRejectsUnsafeWrites(t *testing.T) {
	for _, tc := range []struct {
		name, settings, reply string
		writes                int
		unknown               bool
	}{
		{"external DNS", `{"Type":"Name Servers"}`, "", 0, false},
		{"incomplete zone", `{"Type":"Dynadot DNS","MainDomains":[{"RecordType":"email"}]}`, "", 0, false},
		{"missing subdomain", `{"Type":"Dynadot DNS","SubDomains":[{"RecordType":"txt","Value":"v"}]}`, "", 0, false},
		{"invalid acknowledgement", `{"Type":"Dynadot DNS"}`, "malformed mock-dynadot-key", 1, true},
		{"denied", `{"Type":"Dynadot DNS"}`, `{"SetDnsResponse":{"ResponseCode":-1,"Status":"error","Error":"mock-dynadot-key"}}`, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			p := fixtureProvider(t, "dynadot", Config{"apikey": "mock-dynadot-key"}, "example.invalid", "example.invalid", func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Query().Get("command") {
				case "get_dns":
					fmt.Fprintf(w, `{"GetDnsResponse":{"ResponseCode":0,"GetDns":{"NameServerSettings":%s}}}`, tc.settings)
				case "set_dns2":
					writes++
					fmt.Fprint(w, tc.reply)
				default:
					t.Error("unexpected command")
					w.WriteHeader(400)
				}
			})
			_, err := p.CreateRecord(context.Background(), Record{Name: "www", Type: "A", Value: "192.0.2.1", TTL: 1, Enabled: true})
			var remote *RemoteError
			unknown := errors.As(err, &remote) && remote.UnknownResult
			if err == nil || strings.Contains(err.Error(), "mock-dynadot-key") || writes != tc.writes || unknown != tc.unknown {
				t.Fatal(err, writes, unknown)
			}
		})
	}
}

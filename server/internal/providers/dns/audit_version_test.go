package dns

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// TestAuditRecordVersion reproduces how resources.go and automation/runner.go
// carry the fingerprint of a listed record through a preflight Get into Update.
// fixtureProvider (provider_test.go) sends every request to a local httptest server.
func TestAuditRecordVersion(t *testing.T) {
	for _, kind := range []string{"aliyun", "dnspod", "huawei", "baidu", "aliyunesa", "tencenteo", "huoshan", "jdcloud", "qingcloud", "cloudflare"} {
		t.Run(kind, func(t *testing.T) {
			for _, mode := range []string{"public", "stale", "native", "stale-native"} {
				t.Run(mode, func(t *testing.T) {
					ctx := context.Background()
					var writes atomic.Int32
					p := auditVersionFixture(t, kind, &writes)
					rows, err := p.ListRecords(ctx, ListOptions{Page: 1, PageSize: 50})
					if err != nil || len(rows.Rows) != 1 {
						t.Fatalf("list: %+v, err=%v", rows, err)
					}
					r := rows.Rows[0]
					if r.Name != "www" || r.ID == "" || r.Type != "A" || r.Value != "192.0.2.1" || !r.Enabled || r.TTL != 300 {
						t.Fatalf("bad fixture: %+v", r)
					}
					native := r.Version
					r.Version = RecordVersion(r)
					current, err := p.GetRecord(ctx, r.ID)
					if err != nil || RecordVersion(current) != r.Version || native != current.Version {
						t.Fatalf("preflight mismatch: list=%+v detail=%+v err=%v", r, current, err)
					}
					if native == r.Version || len(r.Version) != 64 || (native == "" && kind != "baidu") {
						t.Fatalf("unexpected versions: native=%q public=%q", native, r.Version)
					}
					switch mode {
					case "native":
						r.Version = native // Baidu supplies no native version.
					case "stale-native":
						r.Version = "2026-01-01T00:00:00Z"
					case "stale":
						previous := r
						previous.TTL = 120
						r.Version = RecordVersion(previous)
					}
					r.TTL = 600
					got, err := p.UpdateRecord(ctx, r.ID, r)
					t.Logf("list and preflight fingerprints equal; native=%q mode=%s content writes=%d err=%v", native, mode, writes.Load(), err)
					if mode == "stale" || mode == "stale-native" {
						if !errors.Is(err, ErrConflict) || writes.Load() != 0 {
							t.Fatal("stale version must conflict without writing")
						}
						return
					}
					if err != nil || writes.Load() != 1 || got.ID != r.ID || got.TTL != 600 {
						t.Fatalf("unchanged source: want TTL 600 with one content write, got TTL=%d writes=%d err=%v", got.TTL, writes.Load(), err)
					}
				})
			}
		})
	}
}

func TestHuaweiMXFingerprintKeepsSiblingPriorities(t *testing.T) {
	c := &cloudREST{base: &base{kind: "huawei", zoneName: "example.invalid"}}
	data := map[string]any{"id": "1", "name": "example.invalid.", "type": "MX", "records": []any{"10 primary.example.invalid.", "20 secondary.example.invalid."}, "ttl": 300, "status": "ACTIVE"}
	listed := c.normalize(data)
	data["zone_id"] = "zone"
	data["updated_at"] = "2026-10-12T08:00:00Z"
	data["line"] = "default_view"
	if !matchesRecordVersion(c.normalize(data), RecordVersion(listed)) {
		t.Fatal("detail-only response fields changed the MX fingerprint")
	}
	data["records"] = []any{"10 primary.example.invalid.", "30 secondary.example.invalid."}
	if matchesRecordVersion(c.normalize(data), RecordVersion(listed)) {
		t.Fatal("stale fingerprint accepted after a sibling MX priority changed")
	}
}

func auditVersionFixture(t *testing.T, kind string, writes *atomic.Int32) Provider {
	t.Helper()
	cfg := Config{"AccessKeyId": "fixture", "AccessKeySecret": "fixture", "SecretAccessKey": "fixture", "SecretId": "fixture", "SecretKey": "fixture", "apikey": "fixture", "access_key_id": "fixture", "secret_access_key": "fixture"}
	zone := "1"
	if kind == "qingcloud" {
		zone = "example.invalid."
	}
	return fixtureProvider(t, kind, cfg, zone, "example.invalid", func(w http.ResponseWriter, req *http.Request) {
		type M = map[string]any
		const stamp = "2026-10-12T08:00:00Z"
		const ip = "192.0.2.1"
		const host = "www.example.invalid"
		path := req.URL.Path
		action := req.FormValue("Action")
		if req.Header.Get("X-TC-Action") != "" {
			action = req.Header.Get("X-TC-Action")
		}
		out := M{}
		update := false
		switch kind {
		case "aliyun":
			a := M{"RecordId": "1", "RR": "www", "Type": "A", "Value": ip, "Line": "default", "TTL": 300, "Status": "ENABLE", "UpdateTimestamp": 1791792000000}
			switch action {
			case "DescribeDomainRecords":
				delete(a, "Line")
				out = M{"DomainRecords": M{"Record": []M{a}}, "TotalCount": 1}
			case "DescribeDomainRecordInfo":
				a["Priority"] = 0
				out = a
			case "UpdateDomainRecord":
				update = true
			case "SetDomainRecordStatus":
			default:
				t.Errorf("unexpected action %s", action)
			}
		case "dnspod":
			switch action {
			case "DescribeRecordList":
				out = M{"RecordList": []M{{"RecordId": 1, "Name": "www", "Type": "A", "Value": ip, "TTL": 300, "Status": "ENABLE", "UpdatedOn": stamp}}, "RecordCountInfo": M{"TotalCount": 1}}
			case "DescribeRecord":
				out = M{"RecordInfo": M{"Id": 1, "SubDomain": "www", "RecordType": "A", "Value": ip, "RecordLineId": "0", "MX": 0, "TTL": 300, "Enabled": 1, "UpdatedOn": stamp}}
			case "ModifyRecord":
				update = true
			case "ModifyRecordStatus":
			default:
				t.Errorf("unexpected action %s", action)
			}
			out = M{"Response": out}
		case "huawei":
			a := M{"id": "1", "name": host + ".", "type": "A", "records": []string{ip}, "ttl": 300, "line": "default_view", "status": "ACTIVE", "updated_at": stamp}
			switch {
			case req.Method == "GET" && strings.HasSuffix(path, "/recordsets"):
				delete(a, "line")
				out = M{"recordsets": []M{a}, "metadata": M{"total_count": 1}}
			case req.Method == "GET":
				out = a
			case strings.HasSuffix(path, "/statuses/set"):
			case req.Method == "PUT":
				update = true
				out = M{"id": "1"}
			default:
				t.Errorf("unexpected method %s", req.Method)
			}
		case "baidu":
			if req.Method == "GET" {
				out = M{"records": []M{{"id": "1", "rr": "www", "type": "A", "value": ip, "line": "default", "ttl": 300, "status": "running"}}}
			} else if req.Method == "PUT" && !req.URL.Query().Has("enable") {
				update = true
			}
		case "aliyunesa":
			a := M{"RecordId": "1", "RecordName": host, "RecordType": "A/AAAA", "Data": M{"Value": ip}, "Ttl": 300, "Proxied": false, "UpdateTime": stamp}
			switch action {
			case "ListRecords":
				out = M{"Records": []M{a}, "TotalCount": 1}
			case "GetRecord":
				out = M{"RecordModel": a}
			case "UpdateRecord":
				update = true
			default:
				t.Errorf("unexpected action %s", action)
			}
		case "tencenteo":
			switch action {
			case "DescribeDnsRecords":
				out = M{"DnsRecords": []M{{"RecordId": "1", "Name": host, "Type": "A", "Content": ip, "Location": "Default", "TTL": 300, "Status": "enable", "ModifiedOn": stamp}}, "TotalCount": 1}
			case "ModifyDnsRecord":
				update = true
			case "ModifyDnsRecordsStatus":
			default:
				t.Errorf("unexpected action %s", action)
			}
			out = M{"Response": out}
		case "huoshan":
			a := M{"RecordID": "1", "Host": "www", "Type": "A", "Value": ip, "TTL": 300, "Enable": true, "UpdatedAt": stamp}
			switch action {
			case "ListRecords":
				out = M{"Records": []M{a}, "TotalCount": 1}
			case "QueryRecord":
				out = a
			case "UpdateRecord":
				update = true
			case "UpdateRecordStatus":
			default:
				t.Errorf("unexpected action %s", action)
			}
			out = M{"Result": out}
		case "jdcloud":
			if req.Method == "GET" {
				out = M{"dataList": []M{{"id": "1", "hostRecord": "www", "type": "A", "hostValue": ip, "ttl": 300, "viewValue": []int{0}, "resolvingStatus": 2, "updateTime": stamp}}, "totalCount": 1}
			} else if req.Method == "PUT" && !strings.HasSuffix(path, "/status") {
				update = true
			}
			out = M{"result": out}
		case "qingcloud":
			a := M{"zone_name": zone, "domain_record_id": "7", "domain_name": host + ".", "rd_type": "A", "view_id": 0, "ttl": 300, "mode": 1, "record": []M{{"data": []M{{"record_value_id": "1", "value": ip, "status": 1}}}}, "create_time": stamp}
			switch path {
			case "/v1/dns/host/":
				out = M{"domains": []M{{"domain_name": host + "."}}, "total_count": 1}
			case "/v1/dns/host_info/":
				out = M{"records": []M{a}}
			case "/v1/dr_id/7":
				if req.Method == "GET" {
					out = M{"data": a}
				} else {
					update = true
				}
			default:
				t.Errorf("unexpected path %s", path)
			}
		case "cloudflare":
			a := M{"id": "1", "name": host, "type": "A", "content": ip, "ttl": 300, "proxied": false, "modified_on": stamp}
			if strings.HasSuffix(path, "/dns_records") {
				out = M{"success": true, "result": []M{a}, "result_info": M{"total_count": 1}}
			} else {
				if req.Method == "PATCH" {
					update = true
					a["ttl"] = 600
				}
				out = M{"success": true, "result": a}
			}
		}
		if update {
			writes.Add(1)
			ttl := req.Form.Get("TTL") + req.Form.Get("Ttl")
			if ttl == "" {
				var body M
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if kind == "jdcloud" {
					body = obj(body, "req")
				}
				ttl = firstString(body, "ttl", "TTL", "Ttl")
			}
			if ttl != "600" {
				t.Errorf("unexpected update TTL %q", ttl)
			}
		}
		if err := json.NewEncoder(w).Encode(out); err != nil {
			t.Error(err)
		}
	})
}

package dns

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestALIASPolicyAndPowerDNSRoundTrip(t *testing.T) {
	record := Record{Type: "ALIAS", Name: "@", Value: "edge.example.org", TTL: 60, Enabled: true}
	supported := 0
	for _, item := range Metadata() {
		err := ValidateProviderRecord(record, "example.org", item.Capabilities)
		switch item.ID {
		case "aliyun", "henet", "powerdns", "spaceship":
			if err != nil {
				t.Fatal(item.ID, err)
			}
			supported++
		default:
			if err == nil {
				t.Fatal(item.ID)
			}
		}
	}
	if supported != 4 {
		t.Fatal(supported)
	}
	value, err := formatContent(record)
	if err != nil || value != "edge.example.org." {
		t.Fatal(value, err)
	}
	if result, _ := parseContent("ALIAS", value); result != record.Value {
		t.Fatal(result)
	}
}
func TestRecordIdentifiersAndZoneOwnership(t *testing.T) {
	ctx := context.Background()
	for _, id := range []string{"", "a/b", "a.b", strings.Repeat("x", 129)} {
		if err := (&cloudflare{}).DeleteRecord(ctx, id); err == nil {
			t.Fatal(id)
		}
		if err := (&cloudflare{}).SetRemark(ctx, id, "test"); err == nil {
			t.Fatal(id)
		}
		if _, _, err := qingID("a_" + id); err == nil {
			t.Fatal(id)
		}
	}
	for _, kind := range []string{"huawei", "qingcloud"} {
		provider := fixtureProvider(t, kind, Config{"access_key_id": "test", "secret_access_key": "test", "AccessKeyId": "test", "SecretAccessKey": "test", "ak": "test", "sk": "test"}, "zone1", "example.invalid", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" {
				t.Error("unexpected write", r.Method)
			}
			fmt.Fprint(w, `{"id":"abc","type":"A","zone_id":"wrong","code":0,"data":{"zone_name":"wrong","domain_record_id":"abc"}}`)
		})
		id := "abc"
		if kind == "qingcloud" {
			id = "abc_1"
		}
		if err := provider.SetStatus(ctx, id, true); err != ErrNotFound {
			t.Fatal(kind, err)
		}
	}
}

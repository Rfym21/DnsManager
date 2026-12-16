package dns

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// Model QingCloud's host-name search independently from the record values.
func TestQingcloudValueSearchExpandsHostsBeforeFiltering(t *testing.T) {
	host := "www.example.invalid."
	value := "192.0.2.42"
	p := fixtureProvider(t, "qingcloud", Config{"access_key_id": "fixture", "secret_access_key": "fixture"}, "example.invalid.", "example.invalid", func(w http.ResponseWriter, r *http.Request) {
		out := map[string]any{"code": 0}
		switch r.URL.Path {
		case "/v1/dns/host/":
			out["domains"], out["total_count"] = []any{}, 0
			if r.URL.Query().Get("search_word") == "" {
				out["domains"], out["total_count"] = []any{map[string]any{"domain_name": host}}, 1
			}
		case "/v1/dns/host_info/":
			out["records"] = []any{map[string]any{"domain_record_id": "7", "domain_name": host, "zone_name": "example.invalid.", "rd_type": "A", "view_id": 0, "ttl": 300, "record": []any{map[string]any{"weight": 2, "data": []any{map[string]any{"record_value_id": "1", "value": value, "status": 1}}}}}}
		default:
			t.Errorf("unexpected read: %s", r.URL.Path)
		}
		json.NewEncoder(w).Encode(out)
	})
	all, err := p.ListRecords(context.Background(), ListOptions{})
	if err != nil || len(all.Rows) != 1 || all.Rows[0].Value != value {
		t.Fatalf("fixture failed: %v %v", all, err)
	}
	filtered, err := p.ListRecords(context.Background(), ListOptions{Keyword: value})
	if err != nil || len(filtered.Rows) != 1 {
		t.Fatalf("value search missed existing record: %v %v", filtered, err)
	}
	if filtered.Rows[0].ID != "7_1" {
		t.Fatal("incorrect record identity")
	}
}

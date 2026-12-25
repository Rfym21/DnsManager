package dns

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
)

func TestAuditSpaceshipFilter(t *testing.T) {
	rows := []map[string]any{
		{"name": "www", "type": "A", "address": "192.0.2.1", "ttl": 300},
		{"name": "verify", "type": "A", "address": "192.0.2.2", "ttl": 300},
		{"name": "verify", "type": "TXT", "strings": []string{"sam", "ple"}, "ttl": 300},
		{"name": "www", "type": "TXT", "value": "unrelated", "ttl": 300},
		{"name": "verify", "type": "TXT", "value": "sample 2", "ttl": 300},
	}
	p := fixtureProvider(t, "spaceship", Config{"apikey": "fixture", "apisecret": "fixture"}, "test.invalid", "test.invalid", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		start, _ := strconv.Atoi(q.Get("skip"))
		n, _ := strconv.Atoi(q.Get("take"))
		if n < 1 || n > 100 || start < 0 || start > len(rows) {
			t.Errorf("bad provider page: skip=%d take=%d", start, n)
			http.Error(w, "invalid page", 400)
			return
		}
		// Return at most two records, even if the client requests more.
		end := min(len(rows), start+min(2, n))
		if err := json.NewEncoder(w).Encode(map[string]any{"items": rows[start:end], "total": len(rows)}); err != nil {
			t.Error(err)
		}
	})
	blocked := false
	for _, tc := range []struct {
		name   string
		opts   ListOptions
		total  int
		values []string
	}{
		{"type", ListOptions{PageSize: 1, Type: "txt"}, 3, []string{"sample"}},
		{"second match", ListOptions{Page: 2, PageSize: 1, Name: "VERIFY", Type: "TXT"}, 2, []string{"sample 2"}},
		{"past end", ListOptions{Page: 3, PageSize: 1, Name: "verify", Type: "TXT"}, 2, nil},
		{"keyword", ListOptions{Keyword: "SAMPLE"}, 2, []string{"sample", "sample 2"}},
		{"host keyword", ListOptions{Keyword: "ERIF", Line: "default"}, 3, []string{"192.0.2.2", "sample", "sample 2"}},
		{"exact value", ListOptions{Value: "sample"}, 1, []string{"sample"}},
		{"wrong line", ListOptions{Line: "other"}, 0, nil},
		{"disabled", ListOptions{Enabled: &blocked}, 0, nil},
		{"unfiltered second page", ListOptions{Page: 2, PageSize: 2}, 5, []string{"sample", "unrelated"}},
		{"unfiltered large page", ListOptions{PageSize: 1000}, 5, []string{"192.0.2.1", "192.0.2.2", "sample", "unrelated", "sample 2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := p.ListRecords(context.Background(), tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			values := []string{}
			for _, row := range result.Rows {
				values = append(values, row.Value)
			}
			if result.Total != tc.total || !slices.Equal(values, tc.values) {
				t.Fatalf("got total=%d values=%v; want total=%d values=%v", result.Total, values, tc.total, tc.values)
			}
		})
	}
}

func TestSpaceshipIncompleteFilteredScanReturnsError(t *testing.T) {
	p := fixtureProvider(t, "spaceship", Config{}, "test.invalid", "test.invalid", func(w http.ResponseWriter, r *http.Request) {
		items := []map[string]any{}
		if r.URL.Query().Get("skip") == "0" {
			items = append(items, map[string]any{"name": "www", "type": "A", "address": "192.0.2.1", "ttl": 300})
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"items": items, "total": 2}); err != nil {
			t.Error(err)
		}
	})
	result, err := p.ListRecords(context.Background(), ListOptions{PageSize: 1, Type: "A"})
	if err == nil || len(result.Rows) != 0 {
		t.Fatalf("accepted partial results: %+v err=%v", result, err)
	}
}

func TestJDCloudRecordWindow(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		keyword                 string
		page, size, total       int
		first, last             int
		firstRemote, lastRemote int
	}{
		{"first 100", "", 1, 100, 207, 1, 100, 1, 2},
		{"start at 101", "", 2, 100, 207, 101, 200, 2, 3},
		{"keyword", "api", 2, 100, 207, 101, 200, 2, 3},
		{"partial last page", "api", 3, 100, 207, 201, 207, 3, 3},
		{"past end", "", 4, 100, 207, 301, 300, 4, 4},
		{"export", "", 1, 1000, 1111, 1, 1000, 1, 11},
		{"export tail", "", 2, 1000, 1111, 1001, 1111, 11, 12},
		{"native size", "", 2, 50, 207, 51, 100, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			p := fixtureProvider(t, "jdcloud", Config{"AccessKeyId": "fixture", "AccessKeySecret": "fixture"}, "1", "test.invalid", func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				page, _ := strconv.Atoi(q.Get("pageNumber"))
				size, _ := strconv.Atoi(q.Get("pageSize"))
				wantPage := tc.firstRemote + int(calls.Add(1)) - 1
				if page != wantPage || page > tc.lastRemote || size != min(tc.size, 99) || q.Get("search") != tc.keyword {
					t.Errorf("unexpected JD request: page=%d size=%d search=%q", page, size, q.Get("search"))
					http.Error(w, "invalid JD page", 400)
					return
				}
				items := []map[string]any{}
				for i := (page-1)*size + 1; i <= min(tc.total, page*size); i++ {
					items = append(items, map[string]any{"id": i, "hostRecord": "api" + strconv.Itoa(i), "type": "A", "hostValue": "192.0.2.1", "ttl": 300, "resolvingStatus": 2})
				}
				if err := json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"totalCount": tc.total, "dataList": items}}); err != nil {
					t.Error(err)
				}
			})
			got, err := p.ListRecords(context.Background(), ListOptions{Page: tc.page, PageSize: tc.size, Keyword: tc.keyword})
			if err != nil {
				t.Fatal(err)
			}
			if got.Total != tc.total || len(got.Rows) != tc.last-tc.first+1 || int(calls.Load()) != tc.lastRemote-tc.firstRemote+1 {
				t.Fatalf("got total=%d rows=%d requests=%d", got.Total, len(got.Rows), calls.Load())
			}
			for i, row := range got.Rows {
				if row.ID != strconv.Itoa(tc.first+i) {
					t.Fatalf("row %d: got ID %s, want %d", i, row.ID, tc.first+i)
				}
			}
		})
	}
}

func TestJDCloudRejectsPartialRecordWindow(t *testing.T) {
	for _, secondTotal := range []int{99, 100} {
		t.Run(strconv.Itoa(secondTotal), func(t *testing.T) {
			p := fixtureProvider(t, "jdcloud", Config{"AccessKeyId": "fixture", "AccessKeySecret": "fixture"}, "1", "test.invalid", func(w http.ResponseWriter, r *http.Request) {
				total := secondTotal
				rows := []map[string]any{}
				if r.URL.Query().Get("pageNumber") == "1" {
					total = 100
					for i := 1; i <= 99; i++ {
						rows = append(rows, map[string]any{"id": i, "type": "A", "hostValue": "192.0.2.1"})
					}
				}
				if err := json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"totalCount": total, "dataList": rows}}); err != nil {
					t.Error(err)
				}
			})
			got, err := p.ListRecords(context.Background(), ListOptions{PageSize: 100})
			if err == nil || len(got.Rows) > 0 {
				t.Fatalf("accepted partial JD records: rows=%d err=%v", len(got.Rows), err)
			}
		})
	}
}

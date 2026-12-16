package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSamWafIdentityAndAxisNowReuse(t *testing.T) {
	chain, key := deployFixture(t)
	leaf, _, _, err := parsePair(chain, key)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path == "/client/v1/certificates/current" && r.Method == "GET" {
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"certificate": chain}})
			return
		}
		if r.Header.Get("X-API-Key") != "test" {
			t.Error("missing API key")
		}
		switch r.URL.Path {
		case "/api/v1/sysinfo/version", "/api/v1/sslconfig/add":
			fmt.Fprint(w, `{"code":0}`)
		case "/api/v1/sslconfig/list":
			fmt.Fprintf(w, `{"code":0,"data":{"list":[{"id":"other","serial_no":0},{"id":"saved","serial_no":%s}]}}`, leaf.SerialNumber)
		case "/api/v1/sslconfig/edit":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			if body["id"] != "saved" {
				t.Error("wrong ID")
			}
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer server.Close()
	cfg := map[string]string{"url": server.URL, "api_key": "test", "token": "test"}
	var saved Info
	opts := Options{Checkpoint: func(_ context.Context, i Info) error { saved = i; return nil }}
	ctx := context.Background()
	sam, err := New("samwaf", cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err = sam.Validate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = sam.Deploy(ctx, chain, key, Target{}, nil); err != nil || saved["certificate_id"] != "saved" {
		t.Fatal(err, saved)
	}
	if _, err = sam.Deploy(ctx, chain, key, Target{}, saved); err != nil {
		t.Fatal(err)
	}
	axis, err := New("axisnow", cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = axis.Deploy(ctx, chain, key, Target{}, Info{"uuid": "current"}); err != nil || calls != 5 {
		t.Fatal(err, calls)
	}
}

func TestKangleMultipleSitesUseIndependentSessions(t *testing.T) {
	chain, key := deployFixture(t)
	logins := 0
	users := []string{}
	writes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("a") {
		case "hello":
			logins++
			if r.Header.Get("Cookie") != "" {
				t.Error("expected a new cookie jar")
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: fmt.Sprint(logins), Path: "/"})
			w.Header().Set("Location", "/admin/?r=test")
			w.WriteHeader(302)
		case "login":
			w.WriteHeader(302)
		case "impLogin":
			users = append(users, r.URL.Query().Get("name"))
			w.WriteHeader(302)
		case "ssl":
			writes++
			fmt.Fprint(w, "成功")
		}
	}))
	defer server.Close()
	p, err := New("kangleadmin", map[string]string{"url": server.URL, "username": "test", "skey": "test"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Deploy(context.Background(), chain, key, Target{Config: map[string]string{"name": "one,two\none"}}, nil)
	if err != nil || logins != 2 || writes != 2 || fmt.Sprint(users) != "[one two]" {
		t.Fatal(err, users, writes)
	}
}

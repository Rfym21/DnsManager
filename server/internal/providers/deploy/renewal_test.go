package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDeploymentBatchOnlyRetriesUnanimousExplicitThrottling(t *testing.T) {
	throttled := rejectedHTTP("fixture", 429, "throttled")
	for _, tc := range []struct {
		name           string
		second         error
		retry, unknown bool
	}{
		{"two throttles", throttled, true, false},
		{"api throttle", &tencentAPIError{Code: "RequestLimitExceeded"}, true, false},
		{"accepted", nil, false, false},
		{"permanent refusal", rejectedHTTP("fixture", 403, "denied"), false, false},
		{"ambiguous", rejectedHTTP("fixture", 502, "gateway"), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info, err := batch(context.Background(), []string{"a", "b"}, Info{}, func(target string) error {
				if target == "a" {
					return throttled
				}
				return tc.second
			})
			var retry interface{ SafeToRetry() bool }
			var partial *PartialError
			if len(info["results"].([]ItemResult)) != 2 || (errors.As(err, &retry) && retry.SafeToRetry()) != tc.retry {
				t.Fatalf("unexpected batch outcome: %v", err)
			}
			if !tc.retry && (!errors.As(err, &partial) || partial.Unknown != tc.unknown) {
				t.Fatal(err)
			}
		})
	}
}

func TestDeploymentKubernetesDestination(t *testing.T) {
	config := func(endpoint, token string) map[string]string {
		return map[string]string{"kubeconfig": fmt.Sprintf(`current-context: local
contexts: [{name: local, context: {cluster: local, user: admin}}]
clusters: [{name: local, cluster: {server: %s}}]
users: [{name: admin, user: {token: %s}}]
`, endpoint, token)}
	}
	first := config("https://cluster.example.invalid", "first")
	if DestinationChanged("k8s", first, config("https://cluster.example.invalid", "second")) {
		t.Fatal("credential rotation changed the destination")
	}
	if !DestinationChanged("k8s", first, config("https://new.example.invalid", "first")) {
		t.Fatal("cluster change went unnoticed")
	}
}

func TestDeploymentAlternateChainCannotReuseLeafOnlyLookup(t *testing.T) {
	leaf, key := aliyunFixturePair(t)
	parsed, _, _, err := parsePair(leaf, key)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := deployFixture(t)
	chain := leaf + other
	if ChainDigest(leaf) == ChainDigest(chain) || ChainDigest(chain) != ChainDigest(strings.ReplaceAll(chain, "\n", "\r\n")) {
		t.Fatal("chain digest must ignore line endings and include intermediates")
	}
	uploads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.FormValue("Action") {
		case "ListUserCertificateOrder":
			fmt.Fprintf(w, `{"CertificateOrderList":[{"SerialNo":"%s","CertificateId":"old"}]}`, parsed.SerialNumber.Text(16))
		case "UploadUserCertificate":
			uploads++
			if r.FormValue("Cert") != chain {
				t.Error("wrong chain uploaded")
			}
			fmt.Fprint(w, `{"CertId":"replacement"}`)
		default:
			t.Error("unexpected request")
		}
	}))
	defer server.Close()
	provider, err := newAliyun(map[string]string{"url": server.URL, "AccessKeyId": "fixture", "AccessKeySecret": "fixture"}, Options{HTTPClient: server.Client(), Checkpoint: func(context.Context, Info) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	prior := Info{"certificate_fingerprint": ChainDigest(leaf), "cert_id": "old", "cert_region": "cn-hangzhou"}
	target := Target{Config: map[string]string{"product": "upload"}, ChainChanged: true}
	info, err := provider.Deploy(context.Background(), chain, key, target, prior)
	if err != nil || info["cert_id"] != "replacement" || uploads != 1 {
		t.Fatal("stale remote certificate reused", err, uploads)
	}
	target.ChainChanged = false
	info, err = provider.Deploy(context.Background(), chain, key, target, info)
	if err != nil || info["cert_id"] != "replacement" || uploads != 1 {
		t.Fatal("same chain uploaded twice", err, uploads)
	}
}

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

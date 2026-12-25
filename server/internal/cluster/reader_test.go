package cluster

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func TestClusterReadOnlyLists(t *testing.T) {
	var mode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("unexpected method or identity")
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/apis/networking.k8s.io/v1/namespaces/apps/ingresses":
			switch mode.Load() {
			case 1:
				http.Error(w, "do-not-echo", 503)
				return
			case 2:
				http.Redirect(w, r, "/forbidden", 302)
				return
			case 3:
				fmt.Fprint(w, `{"kind":"IngressList","items":[]}`)
				return
			}
			if r.URL.Query().Get("continue") == "more+==" {
				if mode.Load() == 4 {
					fmt.Fprint(w, `{"kind":"IngressList","metadata":{"resourceVersion":"43"},"items":[]}`)
					return
				}
				fmt.Fprint(w, `{"kind":"IngressList","metadata":{"resourceVersion":"42"},"items":[]}`)
				return
			}
			fmt.Fprint(w, `{"kind":"IngressList","metadata":{"resourceVersion":"42","continue":"more+=="},"items":[
    {"metadata":{"name":"edge","namespace":"apps","uid":"one"},"spec":{"rules":[{"host":"api.team.example.test","http":{"paths":[{"backend":{"service":{"name":"svc"}}}]}},{"host":"notteam.example.test"},{"host":"*.team.example.test"},{"host":"team.example.test.other.test"}]},"status":{"loadBalancer":{"ingress":[{"ip":"192.0.2.1"},{"ip":"2001:db8::1"}]}}},
    {"metadata":{"name":"late","namespace":"apps","uid":"two"},"spec":{"rules":[{"host":"pending.team.example.test"}]}},
    {"metadata":{"name":"lb","namespace":"apps","uid":"three","annotations":{"dnsmgr.io/use-service-address":"true"}},"spec":{"rules":[{"host":"web.team.example.test","http":{"paths":[{"backend":{"service":{"name":"svc"}}}]}}]}}
   ]}`)
		case "/api/v1/namespaces/apps/services/svc":
			if mode.Load() == 5 {
				http.Error(w, "do-not-echo", 404)
				return
			}
			fmt.Fprint(w, `{"kind":"Service","metadata":{"name":"svc","namespace":"apps","uid":"svc-1"},"spec":{"type":"LoadBalancer"},"status":{"loadBalancer":{"ingress":[{"hostname":"backend.test."}]}}}`)
		default:
			t.Errorf("unexpected API path %s", r.URL.Path)
			w.WriteHeader(403)
		}
	}))
	defer server.Close()
	p := Policy{Zone: "example.test", Suffix: "team.example.test", Namespace: "apps", Endpoint: server.URL, Credentials: Credentials{Token: "fixture", CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))}}
	var first []Entry
	for _, m := range []int32{0, 0, 1, 2, 3, 4, 5, 0} {
		mode.Store(m)
		items, err := Read(t.Context(), p)
		if m != 0 {
			if err == nil || items != nil || strings.Contains(err.Error(), "do-not-echo") {
				t.Fatal("accepted incomplete or redirected list", items, err)
			}
			continue
		}
		if err != nil || len(items) != 4 || items[0].Type != "A" || items[1].Type != "AAAA" || items[2].Kind != "waiting" || items[3].Type != "CNAME" || items[3].Desired[0] != "backend.test" {
			t.Fatal(items, err)
		}
		if first != nil && !reflect.DeepEqual(first, items) {
			t.Fatal("duplicate list was not stable")
		}
		first = items
	}
}

func TestClusterValidation(t *testing.T) {
	for _, endpoint := range []string{"http://api.test", "https://user@api.test", "https://api.test/path", "https://api.test?token=bad", "https://api.test#x", "https://169.254.169.254", "https://127.0.0.1", "https://api.test:99999"} {
		if _, err := client(Policy{Endpoint: endpoint, Namespace: "apps", Credentials: Credentials{Token: "fixture"}}); err == nil {
			t.Errorf("accepted %q", endpoint)
		}
	}
}

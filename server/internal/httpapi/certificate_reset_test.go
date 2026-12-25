package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	certprovider "github.com/dns-manager/dnsmgr/server/internal/providers/cert"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestCertificateResetRequiresFinishedOrder(t *testing.T) {
	t.Setenv("TEST_DATABASE_DSN", "")
	t.Setenv("TEST_DATABASE_DSN_FILE", "")
	a := testAPI(t)
	user, cookie, csrf := testUser(t, a, "admin")
	ctx := context.Background()
	chain, key := materialFixture(t, 10)
	for _, tc := range []struct {
		stage, status string
		want          int
	}{
		{"complete", "issued", http.StatusOK},
		{"complete", "pending", http.StatusConflict},
		{"complete", "complete", http.StatusConflict},
		{"issued", "issued", http.StatusConflict},
		{"issued", "pending", http.StatusConflict},
		{"waiting_dns", "waiting_dns", http.StatusConflict},
		{"cancelled", "cancelled", http.StatusOK},
		{"revoked", "revoked", http.StatusOK},
	} {
		t.Run(tc.stage+"-"+tc.status, func(t *testing.T) {
			cert := automation.CertificateData{AccountID: "local-ca", Status: tc.status, Fullchain: chain, PrivateKey: key, Checkpoint: certprovider.Checkpoint{Stage: tc.stage}}
			raw, err := json.Marshal(cert)
			if err != nil {
				t.Fatal(err)
			}
			o, err := a.Store.SaveObject(ctx, store.Object{Kind: "certificates", Name: t.Name(), OwnerID: user.ID, Data: raw}, true)
			if err != nil {
				t.Fatal(err)
			}
			w := requestAPI(a, "POST", "/api/v1/objects/certificates/"+o.ID+"/actions/reset", cookie, csrf, map[string]any{})
			if w.Code != tc.want {
				t.Fatalf("reset returned %d, want %d", w.Code, tc.want)
			}
			saved, err := a.Store.Object(ctx, o.ID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == http.StatusConflict {
				if saved.Version != o.Version || string(saved.Data) != string(o.Data) {
					t.Fatal("unfinished order changed on reset")
				}
				return
			}
			var got automation.CertificateData
			if err = json.Unmarshal(saved.Data, &got); err != nil {
				t.Fatal(err)
			}
			if got.Checkpoint.Stage != "" || got.Fullchain != chain || got.PrivateKey != key || (got.Status == "issued") != (tc.status == "issued") {
				t.Fatal("reset failed to clear order state or changed issued material")
			}
		})
	}
}

package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func checkEndpoint(d *deploymentAudit) string { return "deployments/" + d.dep.ID + "/checks" }
func readCheckView(t *testing.T, d *deploymentAudit) automation.DeploymentCheckView {
	t.Helper()
	w := d.call("GET", checkEndpoint(d), nil)
	var view automation.DeploymentCheckView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || strings.Contains(w.Body.String(), "private_key") || strings.Contains(w.Body.String(), "BEGIN ") {
		t.Fatal("unsafe or invalid response", w.Code)
	}
	return view
}
func enableCheckFixture(t *testing.T, d *deploymentAudit, host string) {
	t.Helper()
	w := d.call("PUT", checkEndpoint(d), automation.CertificateCheckPolicy{Enabled: true, Host: host, Mode: "strict", Port: 443, GraceMinutes: 15})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestCertificateCheckAPIAuthorizationAndPolicy(t *testing.T) {
	d := newDeploymentAudit(t, 200, 200, "", "")
	base := "/api/v1/" + checkEndpoint(d)
	if v := readCheckView(t, d); v.Enabled || v.Version != 0 || v.Status != "disabled" {
		t.Fatal(v)
	}
	_, limited, csrf := testUser(t, d.api, "restricted")
	for _, method := range []string{"GET", "POST", "PUT"} {
		if w := requestAPI(d.api, method, base, limited, csrf, nil); w.Code != 403 {
			t.Fatal(method, w.Code)
		}
		if method != "GET" {
			if w := requestAPI(d.api, method, base, d.cookie, "", nil); w.Code != 403 {
				t.Fatal(method, w.Code)
			}
		}
	}
	admin, _, _ := testUser(t, d.api, "admin")
	raw, _ := store.ID()
	if _, err := d.api.Store.DB.Exec(`INSERT INTO api_tokens(id,user_id,name,token_hash,scopes,created_at,expires_at) VALUES(?,?,'fixture',?,'["dns:read"]',UTC_TIMESTAMP(6),?)`, admin.ID, admin.ID, cryptobox.Hash(raw), time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", base, nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	d.api.Router.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("scoped token admitted", w.Code)
	}
	for _, p := range []automation.CertificateCheckPolicy{{Enabled: true, Mode: "strict", Port: 443, Host: "unrelated.invalid"}, {Enabled: true, Mode: "cdn", Port: 443, Host: "material.example.invalid", Addresses: []string{"127.0.0.1"}}} {
		if w := d.call("PUT", checkEndpoint(d), p); w.Code != 422 {
			t.Fatal(w.Code)
		}
	}
	d.initialSuccess()
	enableCheckFixture(t, d, "material.example.invalid")
	if d.tick() != 0 {
		t.Fatal("enabling policy replayed deployment")
	}
	v := readCheckView(t, d)
	if v.Status != "waiting" || v.ReceiptID == "" || v.CheckID != "" {
		t.Fatal(v)
	}
	if w := d.call("POST", checkEndpoint(d), map[string]any{"version": v.Version, "receipt_id": v.ReceiptID, "addresses": []string{"127.0.0.1"}}); w.Code != 400 {
		t.Fatal("accepted an arbitrary recheck address", w.Code)
	}
	if w := d.call("PUT", checkEndpoint(d), map[string]any{"enabled": false, "version": 0}); w.Code != 409 {
		t.Fatal("stale update", w.Code)
	}
	if w := d.call("POST", checkEndpoint(d), RecheckDeploymentRequest{Version: v.Version, ReceiptID: "wrong"}); w.Code != 409 {
		t.Fatal("wrong receipt", w.Code)
	}
	for range 2 {
		if w := d.call("POST", checkEndpoint(d), RecheckDeploymentRequest{Version: v.Version, ReceiptID: v.ReceiptID}); w.Code != 202 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	v = readCheckView(t, d)
	if v.Status != "queued" || v.ReceiptStatus != "confirmed" || v.CheckID == "" || v.JobID == "" || d.calls.Load() != 2 {
		t.Fatal(v)
	}
	if w := d.call("POST", "jobs/"+v.JobID+"/cancel", nil); w.Code != 200 && w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := d.call("PUT", checkEndpoint(d), map[string]any{"enabled": false, "version": v.Version}); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	after := readCheckView(t, d)
	if after.Status != "disabled" || after.ReceiptID != v.ReceiptID || len(after.History) != 1 || d.calls.Load() != 2 {
		t.Fatal(after)
	}
}

func TestCertificateCheckManualResolutionNeverReplays(t *testing.T) {
	d := newDeploymentAudit(t, 200, 403, "", "")
	enableCheckFixture(t, d, "material.example.invalid")
	j := d.execute()
	if j.State != "partial" {
		t.Fatal(j.State)
	}
	d.tick()
	v := readCheckView(t, d)
	if v.ReceiptStatus != "pending" || v.CheckID != "" {
		t.Fatal(v)
	}
	if w := d.call("POST", checkEndpoint(d), RecheckDeploymentRequest{Version: v.Version, ReceiptID: j.ID}); w.Code != 409 {
		t.Fatal(w.Code)
	}
	d.resolve(j.ID, "confirmed_success", 200)
	for range 2 {
		if d.tick() != 0 {
			t.Fatal("repeated deployment")
		}
	}
	v = readCheckView(t, d)
	if v.ReceiptStatus != "confirmed" || v.ReceiptID != j.ID || v.Status != "queued" || v.CheckID == "" || d.calls.Load() != 2 {
		t.Fatal(v)
	}
	var n int
	if err := d.api.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE kind='certificate_check' AND resource_id=?", v.CheckID).Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func TestCertificateCheckAlternateChainRetargetAndMaterial(t *testing.T) {
	chain, other, key := auditAlternateChains(t)
	d := newDeploymentAudit(t, 200, 200, chain, key)
	enableCheckFixture(t, d, "service.example.invalid")
	d.initialSuccess()
	v := readCheckView(t, d)
	if v.Status != "queued" || v.ExpectedChain == "" || v.ExpectedFingerprint == "" {
		t.Fatal(v)
	}
	cert := d.load(d.cert.ID, &automation.CertificateData{})
	d.save("PUT", "certificates/"+cert.ID+"/material", map[string]any{"version": cert.Version, "fullchain": other, "private_key": key}, 200)
	next := readCheckView(t, d)
	if next.Status != "stale" || next.ReceiptStatus != "outdated" || next.ExpectedFingerprint != v.ExpectedFingerprint {
		t.Fatal(next)
	}
	if w := d.call("POST", checkEndpoint(d), RecheckDeploymentRequest{Version: v.Version, ReceiptID: v.ReceiptID}); w.Code != 409 {
		t.Fatal("stale recheck accepted")
	}
	var deployment automation.DeploymentData
	obj := d.load(d.dep.ID, &deployment)
	deployment.Target["bucket"] = "replacement"
	d.save("PATCH", "objects/deployments/"+d.dep.ID, map[string]any{"version": obj.Version, "name": obj.Name, "active": true, "data": map[string]any{"target": deployment.Target}}, 200)
	after := readCheckView(t, d)
	if after.ReceiptStatus != "missing" || after.ReceiptID != "" || after.JobID != "" || len(after.History) != 1 {
		t.Fatal(after)
	}
}

package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

// All data, including the test service, is private to this fixture.
type deploymentAudit struct {
	t            *testing.T
	api          *API
	cookie, csrf string
	cert, dep    store.Object
	runner       *automation.Runner
	calls        atomic.Int32
}

func (d *deploymentAudit) call(method, path string, body any) *httptest.ResponseRecorder {
	return requestAPI(d.api, method, "/api/v1/"+path, d.cookie, d.csrf, body)
}
func (d *deploymentAudit) save(method, path string, body any, code int) store.Object {
	d.t.Helper()
	w := d.call(method, path, body)
	if w.Code != code {
		d.t.Fatalf("%s %s returned %d: %s", method, path, w.Code, w.Body.String())
	}
	var o store.Object
	if err := json.Unmarshal(w.Body.Bytes(), &o); err != nil || o.ID == "" {
		d.t.Fatal("invalid object", err)
	}
	return o
}
func newDeploymentAudit(t *testing.T, certStatus, keyStatus int, chain, key string) *deploymentAudit {
	t.Helper()
	t.Setenv("TEST_DATABASE_DSN", "")
	t.Setenv("TEST_DATABASE_DSN_FILE", "")
	a := testAPI(t)
	_, cookie, csrf := testUser(t, a, "admin")
	d := &deploymentAudit{t: t, api: a, cookie: cookie, csrf: csrf, runner: &automation.Runner{Store: a.Store}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.calls.Add(1)
		if r.Method != "PUT" {
			t.Errorf("wrong method %s", r.Method)
		}
		switch r.URL.Path {
		case "/original/chain.pem":
			w.WriteHeader(certStatus)
		case "/original/key.pem":
			w.WriteHeader(keyStatus)
		case "/replacement/chain.pem", "/replacement/key.pem":
			w.WriteHeader(200)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	if chain == "" {
		chain, key = materialFixture(t, 1)
	}
	d.cert = d.save("POST", "certificates/import", map[string]any{"name": "audit", "fullchain": chain, "private_key": key}, 201)
	account := d.save("POST", "objects/deploy_accounts", map[string]any{"name": "local test double", "active": true, "data": map[string]any{"provider": "s3storage", "config": map[string]string{"endpoint": srv.URL, "AccessKeyId": "fixture", "SecretAccessKey": "fixture"}}}, 200)
	d.dep = d.save("POST", "objects/deployments", map[string]any{"name": "audit deployment", "active": true, "data": map[string]any{"account_id": account.ID, "certificate_id": d.cert.ID, "auto_deploy": true, "retry_policy": map[string]int{"max_attempts": 3, "delay_seconds": 60}, "target": map[string]string{"bucket": "original", "cert_path": "chain.pem", "key_path": "key.pem"}}}, 200)
	return d
}
func (d *deploymentAudit) due() {
	d.t.Helper()
	result, err := d.api.Store.DB.Exec("UPDATE object_schedule_state SET next_run_at=? WHERE object_id=?", time.Now().UTC().Add(-time.Minute), d.dep.ID)
	if err != nil {
		d.t.Fatal(err)
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		d.t.Fatal(n, err)
	}
}
func (d *deploymentAudit) tick() int {
	d.t.Helper()
	if err := d.runner.Tick(context.Background()); err != nil {
		d.t.Fatal(err)
	}
	var n int
	if err := d.api.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE resource_id=? AND state='queued'", d.dep.ID).Scan(&n); err != nil {
		d.t.Fatal(err)
	}
	return n
}
func (d *deploymentAudit) execute() store.Job {
	d.t.Helper()
	if n := d.tick(); n != 1 {
		d.t.Fatal("queued", n)
	}
	return d.runQueued()
}
func (d *deploymentAudit) runQueued() store.Job {
	d.t.Helper()
	var id string
	if err := d.api.Store.DB.QueryRow("SELECT id FROM jobs WHERE resource_id=? AND state='queued'", d.dep.ID).Scan(&id); err != nil {
		d.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	worker := automation.Worker{Store: d.api.Store, Lease: 30 * time.Second, Concurrency: 1, Handlers: d.runner.CertificateHandlers()}
	done := make(chan error, 1)
	go func() { done <- worker.Run(ctx) }()
	defer func() { cancel(); <-done }()
	for ctx.Err() == nil {
		j, err := d.api.Store.Job(ctx, id)
		if err != nil {
			d.t.Fatal(err)
		}
		if j.State != "queued" && j.State != "running" {
			d.t.Logf("job state=%s code=%s attempt=%d/%d remote requests so far=%d", j.State, j.ErrorCode, j.Attempt, j.MaxAttempts, d.calls.Load())
			return j
		}
		time.Sleep(10 * time.Millisecond)
	}
	d.t.Fatal("worker timeout")
	return store.Job{}
}
func (d *deploymentAudit) resolve(id, resolution string, want int) {
	d.t.Helper()
	w := d.call("POST", "jobs/"+id+"/resolve", map[string]string{"resolution": resolution, "reason": "local fixture verified out of band"})
	if w.Code != want {
		d.t.Fatalf("%s: expected %d, got %d %s", resolution, want, w.Code, w.Body.String())
	}
}

func TestAuditDeployPartial(t *testing.T) {
	d := newDeploymentAudit(t, 200, 403, "", "")
	j := d.execute()
	if j.State != "partial" || d.calls.Load() != 2 {
		t.Fatal(j.State)
	}
	d.due()
	if n := d.tick(); n != 0 {
		t.Fatalf("scheduled %d successors before review", n)
	}
	for _, path := range []string{"jobs/" + j.ID + "/retry", "objects/deployments/" + d.dep.ID + "/actions/execute"} {
		if w := d.call("POST", path, nil); w.Code != 409 {
			t.Fatalf("pending deployment accepted %s: %d", path, w.Code)
		}
	}
	var dep automation.DeploymentData
	current := d.load(d.dep.ID, &dep)
	dep.Target["bucket"] = "different"
	if w := d.call("PATCH", "objects/deployments/"+d.dep.ID, map[string]any{"name": current.Name, "version": current.Version, "active": true, "data": map[string]any{"target": dep.Target}}); w.Code != 400 {
		t.Fatal("target changed despite pending submission", w.Code)
	}
	d.resolve(j.ID, "confirmed_no_write", 409)
	d.resolve(j.ID, "confirmed_success", 200)
	if n := d.tick(); n != 0 {
		t.Fatalf("scheduled %d successors after successful review", n)
	}
	if w := d.call("POST", "objects/deployments/"+d.dep.ID+"/actions/execute", nil); w.Code != 202 {
		t.Fatal("manual execution still blocked", w.Code, w.Body.String())
	}
}

func TestAuditDeployLegacyBlockedSuccessor(t *testing.T) {
	d := newDeploymentAudit(t, 200, 403, "", "")
	first := d.execute()
	if first.State != "partial" {
		t.Fatal(first.State)
	}
	// Reconstruct a pre-upgrade queue by temporarily hiding the partial state
	// from CreateJob. Both executions go through the production worker.
	setState := func(state string) {
		if _, err := d.api.Store.DB.Exec("UPDATE jobs SET state=? WHERE id=?", state, first.ID); err != nil {
			t.Fatal(err)
		}
	}
	setState("failed")
	if w := d.call("POST", "objects/deployments/"+d.dep.ID+"/actions/execute", nil); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	setState("partial")
	second := d.runQueued()
	if second.State != "unknown" || len(second.Checkpoint) != 0 || d.calls.Load() != 2 {
		t.Fatal("expected legacy guard, zero new requests", second.State)
	}
	d.resolve(second.ID, "confirmed_no_write", 409)
	d.resolve(first.ID, "confirmed_success", 200)
	var before, after automation.DeploymentData
	original := d.load(d.dep.ID, &before)
	d.resolve(second.ID, "confirmed_success", 409)
	if _, err := d.api.Store.DB.Exec("UPDATE jobs SET error_message='ambiguous provider response' WHERE id=?", second.ID); err != nil {
		t.Fatal(err)
	}
	d.resolve(second.ID, "confirmed_no_write", 409)
	if _, err := d.api.Store.DB.Exec("UPDATE jobs SET error_message=? WHERE id=?", second.ErrorMessage, second.ID); err != nil {
		t.Fatal(err)
	}
	d.resolve(second.ID, "confirmed_no_write", 200)
	saved := d.load(d.dep.ID, &after)
	if saved.Version != original.Version || string(saved.Data) != string(original.Data) || after.DeployedFingerprint == "" {
		t.Fatal("legacy recovery changed original receipt")
	}
	j, err := d.api.Store.Job(context.Background(), second.ID)
	if err != nil || j.State != "failed" || j.ErrorCode != "confirmed_no_write" {
		t.Fatal("legacy job not released", err, j.State)
	}
	if w := d.call("POST", "objects/deployments/"+d.dep.ID+"/actions/execute", nil); w.Code != 202 || d.calls.Load() != 2 {
		t.Fatal("recovered deployment remains blocked", w.Code, w.Body.String())
	}
}
func TestAuditDeployAllThrottled(t *testing.T) {
	d := newDeploymentAudit(t, 429, 429, "", "")
	j := d.execute()
	if j.State != "retry" || j.Attempt != 1 || j.MaxAttempts != 3 || j.HasDeploymentSubmission() || time.Until(j.NextRunAt) < 50*time.Second {
		t.Errorf("two 429s, neither PUT accepted, expected retry, got %s", j.State)
	}
}

func TestAuditDeployCheckpointAloneBlocksReplay(t *testing.T) {
	d := newDeploymentAudit(t, 200, 200, "", "")
	if n := d.tick(); n != 1 {
		t.Fatal(n)
	}
	ctx := context.Background()
	claimed, err := d.api.Store.ClaimJob(ctx, "fixture", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var cert automation.CertificateData
	d.load(d.cert.ID, &cert)
	marker := map[string]any{"_dnsmgr_submit": map[string]string{"job_id": claimed.ID, "fingerprint": cert.Fingerprint}}
	if err = d.api.Store.CheckpointJob(ctx, claimed, marker); err != nil {
		t.Fatal(err)
	}
	if _, err = d.api.Store.DB.Exec("UPDATE jobs SET state='queued',lease_owner=NULL,lease_until=NULL WHERE id=?", claimed.ID); err != nil {
		t.Fatal(err)
	}
	if recovered := d.runQueued(); recovered.State != "unknown" || d.calls.Load() != 0 {
		t.Fatal("checkpoint-only submission replayed", recovered.State)
	}
	d.resolve(claimed.ID, "confirmed_no_write", 200)
}

func TestAuditDeployRetryCannotRestorePreviousTarget(t *testing.T) {
	d := newDeploymentAudit(t, 403, 403, "", "")
	ctx := context.Background()
	var dep automation.DeploymentData
	current := d.load(d.dep.ID, &dep)
	dep.Info = map[string]any{"cert_id": "old-target"}
	current.Data, _ = json.Marshal(dep)
	if _, err := d.api.Store.SaveObject(ctx, current, false); err != nil {
		t.Fatal(err)
	}
	// A legacy job does not have a config_version fence.
	j, err := d.api.Store.CreateJob(ctx, store.Job{Kind: "deployments", OwnerID: current.OwnerID, ResourceID: d.dep.ID, Payload: []byte(`{"action":"execute"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if failed := d.runQueued(); failed.State != "partial" {
		t.Fatal(failed.State)
	}
	d.resolve(j.ID, "confirmed_no_write", 200)
	j, err = d.api.Store.Job(ctx, j.ID)
	if err != nil || !bytes.Contains(j.Checkpoint, []byte("old-target")) || j.HasDeploymentSubmission() {
		t.Fatal("fixture lost old resource reference", err)
	}
	current = d.load(d.dep.ID, &dep)
	dep.Target["bucket"] = "replacement"
	d.save("PATCH", "objects/deployments/"+d.dep.ID, map[string]any{"name": current.Name, "version": current.Version, "active": true, "data": map[string]any{"target": dep.Target}}, 200)
	if w := d.call("POST", "jobs/"+j.ID+"/retry", nil); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	if result := d.runQueued(); result.State != "succeeded" || d.calls.Load() != 4 || bytes.Contains(result.Checkpoint, []byte("old-target")) {
		t.Fatal("retry restored a stale target ID", result.State)
	}
	var saved automation.DeploymentData
	d.load(d.dep.ID, &saved)
	if _, exists := saved.Info["cert_id"]; exists {
		t.Fatal("obsolete target ID was written back to the deployment")
	}
	if saved.Info["_dnsmgr_chain"] == nil {
		t.Fatal("missing internal chain digest")
	}
	if w := d.call("GET", "objects/deployments/"+d.dep.ID, nil); w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("_dnsmgr_chain")) {
		t.Fatal("internal version exposed in deployment response", w.Code)
	}
}
func (d *deploymentAudit) load(id string, out any) store.Object {
	d.t.Helper()
	o, err := d.api.Store.Object(context.Background(), id)
	if err != nil {
		d.t.Fatal(err)
	}
	if err = json.Unmarshal(o.Data, out); err != nil {
		d.t.Fatal(err)
	}
	return o
}
func (d *deploymentAudit) initialSuccess() {
	d.t.Helper()
	j := d.execute()
	if j.State != "succeeded" || d.calls.Load() != 2 {
		d.t.Fatal("initial deployment failed")
	}
	d.due()
	if n := d.tick(); n != 0 {
		d.t.Fatalf("unchanged successful deployment has %d queued jobs", n)
	}
}
func TestAuditDeployTargetChange(t *testing.T) {
	d := newDeploymentAudit(t, 200, 200, "", "")
	d.initialSuccess()
	var dep automation.DeploymentData
	current := d.load(d.dep.ID, &dep)
	if !dep.AutoDeploy || dep.DeployedFingerprint == "" {
		t.Fatal("invalid initial state")
	}
	dep.Target["bucket"] = "replacement"
	d.save("PATCH", "objects/deployments/"+d.dep.ID, map[string]any{"version": current.Version, "name": current.Name, "active": true, "data": map[string]any{"target": dep.Target}}, 200)
	var next automation.DeploymentData
	saved := d.load(d.dep.ID, &next)
	if !saved.Active || !next.AutoDeploy || next.Target["bucket"] != "replacement" {
		t.Fatal("target change missing")
	}
	if next.DeployedFingerprint != "" || len(next.Info) > 0 || !next.LastRun.IsZero() {
		t.Fatal("changed target retained previous deployment receipts")
	}
	if n := d.tick(); n != 1 {
		t.Errorf("expected 1 queued deployment to replacement, got %d", n)
	}
}

// Issue one leaf and two valid intermediates with the same subject and key,
// each signed by a distinct root. Verify both paths locally before import.
func auditAlternateChains(t *testing.T) (string, string, string) {
	t.Helper()
	gen := func() ed25519.PrivateKey {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	issue := func(serial int64, name string, key ed25519.PrivateKey, parent *x509.Certificate, signer ed25519.PrivateKey, ca bool) *x509.Certificate {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature}
		if ca {
			tpl.KeyUsage |= x509.KeyUsageCertSign
		} else {
			tpl.DNSNames = []string{name}
		}
		if parent == nil {
			parent = tpl
		}
		raw, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	pemCert := func(c *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	keyA, keyB, issuerKey, leafKey := gen(), gen(), gen(), gen()
	a := issue(1, "Root A", keyA, nil, keyA, true)
	b := issue(2, "Root B", keyB, nil, keyB, true)
	ia := issue(3, "Intermediate", issuerKey, a, keyA, true)
	ib := issue(4, "Intermediate", issuerKey, b, keyB, true)
	leaf := issue(5, "service.example.invalid", leafKey, ia, issuerKey, false)
	for _, chain := range [][2]*x509.Certificate{{ia, a}, {ib, b}} {
		roots := x509.NewCertPool()
		roots.AddCert(chain[1])
		intermediates := x509.NewCertPool()
		intermediates.AddCert(chain[0])
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "service.example.invalid"}); err != nil {
			t.Fatal(err)
		}
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return pemCert(leaf) + pemCert(ia), pemCert(leaf) + pemCert(ib), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}
func TestAuditDeployAlternateChain(t *testing.T) {
	oldChain, newChain, key := auditAlternateChains(t)
	d := newDeploymentAudit(t, 200, 200, oldChain, key)
	d.initialSuccess()
	var old, next automation.CertificateData
	cert := d.load(d.cert.ID, &old)
	d.save("PUT", "certificates/"+cert.ID+"/material", map[string]any{"version": cert.Version, "fullchain": newChain, "private_key": key}, 200)
	d.load(cert.ID, &next)
	if old.Fullchain != oldChain || next.Fullchain != newChain || old.Fullchain == next.Fullchain || next.PrivateKey != key {
		t.Fatal("new chain was not saved as expected")
	}
	if next.Fingerprint != old.Fingerprint {
		t.Fatal("leaf fingerprint changed with the chain")
	}
	if n := d.tick(); n != 1 {
		t.Errorf("expected 1 queued deployment with alternate intermediate, got %d", n)
	}
}
func TestAuditDeployNewLeafControl(t *testing.T) {
	d := newDeploymentAudit(t, 200, 200, "", "")
	d.initialSuccess()
	chain, key := materialFixture(t, 2)
	d.save("PUT", "certificates/"+d.cert.ID+"/material", map[string]any{"version": d.cert.Version, "fullchain": chain, "private_key": key}, 200)
	if n := d.tick(); n != 1 {
		t.Errorf("expected 1 queued deployment after leaf change, got %d", n)
	}
}

func TestAuditDeployResolutionUsesSubmittedChain(t *testing.T) {
	oldChain, newChain, key := auditAlternateChains(t)
	d := newDeploymentAudit(t, 200, 403, oldChain, key)
	j := d.execute()
	if j.State != "partial" {
		t.Fatal(j.State)
	}
	d.due()
	d.save("PUT", "certificates/"+d.cert.ID+"/material", map[string]any{"version": d.cert.Version, "fullchain": newChain, "private_key": key}, 200)
	if n := d.tick(); n != 0 {
		t.Fatal("new chain scheduled before original resolution", n)
	}
	d.resolve(j.ID, "confirmed_success", 200)
	if n := d.tick(); n != 1 {
		t.Fatal("original resolution incorrectly credited the replacement chain", n)
	}
}

func TestAuditDeployAccountAndCredentialChanges(t *testing.T) {
	d := newDeploymentAudit(t, 200, 200, "", "")
	d.initialSuccess()
	var dep automation.DeploymentData
	d.load(d.dep.ID, &dep)
	var account automation.DeployAccountData
	current := d.load(dep.AccountID, &account)
	update := func() {
		current = d.save("PATCH", "objects/deploy_accounts/"+dep.AccountID, map[string]any{"name": current.Name, "version": current.Version, "active": true, "data": map[string]any{"config": account.Config}}, 200)
	}
	account.Config["SecretAccessKey"] = "rotated"
	account.Config["AccessKeyId"] = "secondary"
	update()
	if n := d.tick(); n != 0 {
		t.Fatal("credential rotation redeployed", n)
	}
	var writes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writes.Add(1); w.WriteHeader(200) }))
	defer server.Close()
	account.Config["endpoint"] = server.URL
	update()
	if j := d.execute(); j.State != "succeeded" || writes.Load() != 2 || d.calls.Load() != 2 {
		t.Fatal("endpoint change did not write to new endpoint", j.State, writes.Load())
	}
	d.due()
	if n := d.tick(); n != 0 {
		t.Fatal("endpoint redeployment repeated", n)
	}
	current = d.load(d.dep.ID, &dep)
	other := d.save("POST", "objects/deploy_accounts", map[string]any{"name": "other", "active": true, "data": account}, 200)
	d.save("PATCH", "objects/deployments/"+d.dep.ID, map[string]any{"name": current.Name, "version": current.Version, "active": true, "data": map[string]any{"account_id": other.ID}}, 200)
	if n := d.tick(); n != 1 {
		t.Fatal("new account not scheduled", n)
	}
}

func TestAuditDeployLegacyChain(t *testing.T) {
	oldChain, newChain, key := auditAlternateChains(t)
	d := newDeploymentAudit(t, 200, 200, oldChain, key)
	d.initialSuccess()
	var dep automation.DeploymentData
	current := d.load(d.dep.ID, &dep)
	delete(dep.Info, "_dnsmgr_chain")
	delete(dep.Info, "_dnsmgr_destination")
	current.Data, _ = json.Marshal(dep)
	if _, err := d.api.Store.SaveObject(context.Background(), current, false); err != nil {
		t.Fatal(err)
	}
	if n := d.tick(); n != 0 {
		t.Fatal("upgrade replayed a legacy deployment", n)
	}
	d.save("PUT", "certificates/"+d.cert.ID+"/material", map[string]any{"version": d.cert.Version, "fullchain": newChain, "private_key": key}, 200)
	if j := d.execute(); j.State != "succeeded" || d.calls.Load() != 4 {
		t.Fatal("legacy deployment did not update the chain", j.State)
	}
	d.due()
	if n := d.tick(); n != 0 {
		t.Fatal("legacy chain upgrade repeated", n)
	}
}

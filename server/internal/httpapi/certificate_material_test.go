package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func materialFixture(t *testing.T, serial int64) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "material.example.invalid"}, DNSNames: []string{"material.example.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
}

func TestCertificateMaterialReplacementPreservesDeploymentAndRejectsStaleVersion(t *testing.T) {
	a := testAPI(t)
	user, cookie, csrf := testUser(t, a, "admin")
	chain, key := materialFixture(t, 1)
	w := requestAPI(a, "POST", "/api/v1/certificates/import", cookie, csrf, map[string]any{"name": "manual fixture", "fullchain": chain, "private_key": key})
	if w.Code != 201 {
		t.Fatal(w.Code)
	}
	var cert store.Object
	json.Unmarshal(w.Body.Bytes(), &cert)
	var old automation.CertificateData
	json.Unmarshal(cert.Data, &old)
	raw, _ := json.Marshal(automation.DeploymentData{CertificateID: cert.ID, AccountID: "offline", AutoDeploy: true, DeployedFingerprint: old.Fingerprint})
	dep, err := a.Store.SaveObject(context.Background(), store.Object{Kind: "deployments", OwnerID: user.ID, Name: "deployment", Data: raw, Active: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	chain, key = materialFixture(t, 2)
	body := map[string]any{"version": cert.Version, "fullchain": chain, "private_key": key}
	w = requestAPI(a, "PUT", "/api/v1/certificates/"+cert.ID+"/material", cookie, csrf, body)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	saved, err := a.Store.Object(context.Background(), cert.ID)
	if err != nil {
		t.Fatal(err)
	}
	var next automation.CertificateData
	json.Unmarshal(saved.Data, &next)
	if next.Fingerprint == old.Fingerprint || next.PrivateKey != key || saved.ID != cert.ID || saved.Name != cert.Name {
		t.Fatal("replacement did not retain identity and update materials")
	}
	if w = requestAPI(a, "PUT", "/api/v1/certificates/"+cert.ID+"/material", cookie, csrf, body); w.Code != 409 {
		t.Fatal("stale update accepted", w.Code)
	}
	storedDep, err := a.Store.Object(context.Background(), dep.ID)
	if err != nil {
		t.Fatal(err)
	}
	var binding automation.DeploymentData
	json.Unmarshal(storedDep.Data, &binding)
	if binding.CertificateID != saved.ID || binding.DeployedFingerprint == next.Fingerprint {
		t.Fatal("deployment not eligible for updated certificate")
	}
	if err = (&automation.Runner{Store: a.Store}).Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	var queued int
	if err = a.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE resource_id=? AND state='queued'", dep.ID).Scan(&queued); err != nil || queued != 1 {
		t.Fatal("renewed manual certificate did not queue deployment", queued, err)
	}
	_, restrictedCookie, restrictedCSRF := testUser(t, a, "restricted")
	body["version"] = saved.Version
	if w = requestAPI(a, "PUT", "/api/v1/certificates/"+cert.ID+"/material", restrictedCookie, restrictedCSRF, body); w.Code != 403 {
		t.Fatal("restricted replacement allowed", w.Code)
	}
}

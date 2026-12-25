package automation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	certprovider "github.com/dns-manager/dnsmgr/server/internal/providers/cert"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

// The local ACME fixture models an already authorized identifier (ready).
// It creates one certificate per order and returns the same PEM on re-download.
func TestAuditRenewCreatesFreshACMEOrder(t *testing.T) {
	for _, mode := range []string{"control-new-resource", "manual", "scheduled", "before-order", "interrupted-download", "after-commit"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("TEST_DATABASE_DSN", "")
			t.Setenv("TEST_DATABASE_DSN_FILE", "")
			s := workerStore(t)
			user := workerUser(t, s)
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			const name = "renew.example.invalid"
			caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			ca := &x509.Certificate{Subject: pkix.Name{CommonName: "Local test CA"}, PublicKey: &caKey.PublicKey, IsCA: true, BasicConstraintsValid: true}
			now := time.Now().UTC().Truncate(time.Second)
			var mu sync.Mutex
			orders, finalized, downloads := 0, 0, 0
			chains := map[int][]byte{}
			fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				base := "https://" + r.Host
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Replay-Nonce", "nonce-fixture")
				send := func(v any) {
					if e := json.NewEncoder(w).Encode(v); e != nil {
						t.Error(e)
					}
				}
				order := func(id int) map[string]any {
					doc := map[string]any{"status": "ready", "identifiers": []map[string]string{{"type": "dns", "value": name}}, "finalize": fmt.Sprintf("%s/finalize/%d", base, id)}
					if chains[id] != nil {
						doc["status"] = "valid"
						doc["certificate"] = fmt.Sprintf("%s/certificate/%d", base, id)
					}
					return doc
				}
				switch r.URL.Path {
				case "/directory":
					send(map[string]string{"newNonce": base + "/nonce", "newAccount": base + "/account/new", "newOrder": base + "/order/new", "revokeCert": base + "/revoke"})
				case "/nonce":
					w.WriteHeader(http.StatusNoContent)
				case "/account/new", "/account/1":
					w.Header().Set("Location", base+"/account/1")
					if r.URL.Path == "/account/new" {
						w.WriteHeader(http.StatusCreated)
					}
					send(map[string]string{"status": "valid"})
				case "/order/new":
					orders++
					w.Header().Set("Location", fmt.Sprintf("%s/order/%d", base, orders))
					w.WriteHeader(http.StatusCreated)
					send(order(orders))
				default:
					route, suffix, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
					id, e := strconv.Atoi(suffix)
					if !ok || e != nil || id < 1 || id > orders {
						t.Errorf("invalid route: %s", r.URL.Path)
						w.WriteHeader(404)
						return
					}
					switch route {
					case "order":
						send(order(id))
					case "finalize":
						if chains[id] != nil {
							t.Errorf("duplicate finalize %d", id)
							w.WriteHeader(400)
							return
						}
						csr, e := auditACMERequest(r)
						if e != nil {
							t.Error(e)
							w.WriteHeader(400)
							return
						}
						leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(id)), Subject: csr.Subject, DNSNames: csr.DNSNames, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Duration(id) * 14 * 24 * time.Hour)}
						der, e := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, caKey)
						if e != nil {
							t.Error(e)
							w.WriteHeader(400)
							return
						}
						chains[id] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
						finalized++
						send(order(id))
					case "certificate":
						if chains[id] == nil {
							t.Errorf("no issuance for %d", id)
							w.WriteHeader(404)
							return
						}
						w.Header().Set("Content-Type", "application/pem-certificate-chain")
						downloads++
						if mode == "interrupted-download" && downloads == 2 {
							_, _ = w.Write([]byte("truncated response"))
							return
						}
						_, _ = w.Write(chains[id])
					default:
						t.Errorf("unexpected route: %s", r.URL.Path)
						w.WriteHeader(404)
					}
				}
			}))
			defer fixture.Close()
			previous := http.DefaultTransport
			// The production client clones DefaultTransport. Only the local TLS fixture is permitted.
			tr := fixture.Client().Transport.(*http.Transport).Clone()
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != fixture.Listener.Addr().String() {
					return nil, fmt.Errorf("unexpected connection %s", addr)
				}
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}
			http.DefaultTransport = tr
			defer func() { http.DefaultTransport = previous }()
			mustJSON := func(v any) json.RawMessage {
				raw, e := json.Marshal(v)
				if e != nil {
					t.Fatal(e)
				}
				return raw
			}
			create := func(kind string, data any) store.Object {
				o, e := s.SaveObject(ctx, store.Object{Kind: kind, Name: kind + mode, OwnerID: user.ID, Active: true, Data: mustJSON(data)}, true)
				if e != nil {
					t.Fatal(e)
				}
				return o
			}
			issuer := create("issuer_accounts", IssuerAccountData{Provider: "customacme", Config: map[string]string{"directory": fixture.URL + "/directory", "email": "audit@example.invalid"}})
			request := CertificateData{AccountID: issuer.ID, Domains: []string{name}, KeyType: "ECDSA", KeySize: 256, AutoRenew: true, RenewBeforeDays: 21}
			resource := create("certificates", request)
			runner := &Runner{Store: s, LookupCNAME: func(context.Context, string) (string, error) { return "", fmt.Errorf("unexpected DNS lookup") }}
			worker := Worker{Store: s, Lease: time.Minute, Handlers: runner.CertificateHandlers()}
			run := func(action string, scheduled bool, wantState string) CertificateData {
				t.Helper()
				if scheduled {
					if e := runner.Tick(ctx); e != nil {
						t.Fatal(e)
					}
				} else {
					_, e := s.CreateJob(ctx, store.Job{Kind: resource.Kind, ResourceID: resource.ID, OwnerID: user.ID, Payload: mustJSON(map[string]any{"action": action, "config_version": resource.ConfigVersion})})
					if e != nil {
						t.Fatal(e)
					}
				}
				job, e := s.ClaimJob(ctx, "local-acme-fixture", time.Minute)
				if e != nil {
					t.Fatal(e)
				}
				var payload struct {
					Action    string
					Scheduled bool
				}
				if json.Unmarshal(job.Payload, &payload) != nil || payload.Action != action || payload.Scheduled != scheduled || job.ResourceID != resource.ID {
					t.Fatalf("unexpected job: %s", job.Payload)
				}
				if action == "renew" && (mode == "before-order" || mode == "after-commit") {
					if mode == "before-order" {
						// Only the job checkpoint was updated. The resource still has order 1.
						e = s.CheckpointJob(ctx, job, certprovider.Checkpoint{Version: 1, Provider: "customacme"})
					} else {
						// Simulate interruption after material was committed but before CompleteJob.
						_, e = runner.certificate(ctx, job)
					}
					if e != nil {
						t.Fatal(e)
					}
					job, e = s.Job(ctx, job.ID)
					if e != nil || len(job.Checkpoint) == 0 {
						t.Fatal("missing job checkpoint", e)
					}
				}
				worker.execute(ctx, job)
				done, e := s.Job(ctx, job.ID)
				if e != nil || done.State != wantState {
					t.Fatalf("%s: state=%s error=%s err=%v", action, done.State, done.ErrorMessage, e)
				}
				saved, e := s.Object(ctx, resource.ID)
				if e != nil {
					t.Fatal(e)
				}
				var cert CertificateData
				if e = json.Unmarshal(saved.Data, &cert); e != nil {
					t.Fatal(e)
				}
				if wantState == "succeeded" && (cert.Status != "issued" || cert.Checkpoint.Stage != "complete" || cert.Fingerprint == "" || cert.NotAfter.IsZero()) {
					t.Fatal("missing issued certificate")
				}
				mu.Lock()
				defer mu.Unlock()
				t.Logf("action=%s scheduled=%t job=%s checkpoint=%s order=%s orders=%d finalized=%d downloads=%d fingerprint=%s not_after=%s", action, scheduled, done.State, cert.Checkpoint.Stage, strings.TrimPrefix(cert.Checkpoint.OrderURL, fixture.URL), orders, finalized, downloads, cert.Fingerprint[:12], cert.NotAfter.Format(time.RFC3339))
				return cert
			}
			first := run("execute", false, "succeeded")
			action := "renew"
			if mode == "control-new-resource" {
				resource = create("certificates", request)
				action = "execute"
			} else if mode == "interrupted-download" {
				partial := run(action, false, "failed")
				if partial.Checkpoint.Stage != "issued" || partial.Status == "issued" || partial.Fingerprint != first.Fingerprint || partial.PrivateKey != first.PrivateKey {
					t.Fatal("incomplete download replaced the original certificate or lost its checkpoint")
				}
			}
			next := run(action, mode == "scheduled", "succeeded")
			mu.Lock()
			defer mu.Unlock()
			wantDownloads := 2
			if mode == "interrupted-download" {
				wantDownloads++
			}
			if orders != 2 || finalized != 2 || downloads != wantDownloads || next.Fingerprint == first.Fingerprint || !next.NotAfter.After(first.NotAfter) || next.Checkpoint.OrderURL == first.Checkpoint.OrderURL {
				t.Fatalf("expected a new order and extended expiry: orders=%d finalized=%d downloads=%d same_fingerprint=%t same_expiry=%t", orders, finalized, downloads, next.Fingerprint == first.Fingerprint, next.NotAfter.Equal(first.NotAfter))
			}
		})
	}
}

func auditACMERequest(r *http.Request) (*x509.CertificateRequest, error) {
	var jws struct{ Payload string }
	if e := json.NewDecoder(r.Body).Decode(&jws); e != nil {
		return nil, e
	}
	raw, e := base64.RawURLEncoding.DecodeString(jws.Payload)
	if e != nil {
		return nil, e
	}
	var body struct{ CSR string }
	if e = json.Unmarshal(raw, &body); e != nil {
		return nil, e
	}
	der, e := base64.RawURLEncoding.DecodeString(body.CSR)
	if e != nil {
		return nil, e
	}
	csr, e := x509.ParseCertificateRequest(der)
	if e != nil {
		return nil, e
	}
	return csr, csr.CheckSignature()
}

package automation

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/notifications"
	deployprovider "github.com/dns-manager/dnsmgr/server/internal/providers/deploy"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

type checkFixture struct {
	t                     *testing.T
	runner                *Runner
	user                  store.Principal
	pki                   checkPKI
	target, account, cert store.Object
	chain                 string
}

func setupCheckFixture(t *testing.T, grace int) *checkFixture {
	t.Helper()
	return setupCheckFixtureOnStore(t, workerStore(t), grace)
}

func setupCheckFixtureOnStore(t *testing.T, s *store.Store, grace int) *checkFixture {
	t.Helper()
	user := workerUser(t, s)
	ctx := t.Context()
	f := &checkFixture{t: t, runner: &Runner{Store: s}, user: store.Principal{User: user}, pki: checkCertificateFixture(t)}
	save := func(kind string, data any) store.Object {
		raw, _ := json.Marshal(data)
		obj, err := s.SaveObject(ctx, store.Object{Kind: kind, OwnerID: user.ID, Name: "TLS fixture", Active: true, Data: raw}, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.DB.Exec("DELETE FROM objects WHERE id=?", obj.ID) })
		return obj
	}
	for _, cert := range f.pki.current.Certificate {
		f.chain += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
	}
	f.cert = save("certificates", CertificateData{Domains: []string{checkFixtureHost}, Status: "issued", Fullchain: f.chain, Fingerprint: f.pki.fingerprint, PrivateKey: "sensitive-material-must-not-appear"})
	f.account = save("deploy_accounts", DeployAccountData{Config: map[string]string{"secret": "sensitive-material-must-not-appear"}})
	f.target = save("deployments", DeploymentData{AccountID: f.account.ID, CertificateID: f.cert.ID, Target: map[string]string{"secret": "sensitive-material-must-not-appear"}})
	t.Cleanup(func() { s.DB.Exec("DELETE FROM certificate_checks WHERE deployment_id=?", f.target.ID) })
	if v := f.view(); v.Enabled || v.Status != "disabled" {
		t.Fatal(v)
	}
	p := checkFixturePolicy()
	p.GraceMinutes = grace
	if _, err := ConfigureDeploymentChecks(ctx, s, f.user, f.target.ID, p); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *checkFixture) edit(id string, patch map[string]any) {
	f.t.Helper()
	s := f.runner.Store
	ctx := f.t.Context()
	o, err := s.Object(ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(o.Data, &m)
	for k, v := range patch {
		m[k] = v
	}
	enc, err := s.Encrypt("object:"+id, m)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err = s.DB.ExecContext(ctx, "UPDATE objects SET data_ciphertext=?,version=version+1 WHERE id=?", enc, id); err != nil {
		f.t.Fatal(err)
	}
}

func (f *checkFixture) deploy(receipt string, at time.Time) {
	f.t.Helper()
	info := deployprovider.Info{}
	DeploymentVersion{Chain: deployprovider.ChainDigest(f.chain)}.Save(info)
	f.edit(f.target.ID, map[string]any{"info": info, "last_run": at, "deployed_fingerprint": f.pki.fingerprint, "deployment_job_id": receipt, "deployed_certificate_id": f.cert.ID})
	for range 2 {
		if err := f.runner.scheduleCertificateChecks(f.t.Context()); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *checkFixture) view() DeploymentCheckView {
	f.t.Helper()
	view, err := DeploymentChecks(f.t.Context(), f.runner.Store, f.target.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	raw, _ := json.Marshal(view)
	if strings.Contains(string(raw), "sensitive-material") || strings.Contains(string(raw), "BEGIN CERTIFICATE") {
		f.t.Fatal("sensitive response")
	}
	return view
}

func (f *checkFixture) claim() store.Job {
	f.t.Helper()
	v := f.view()
	j, err := f.runner.Store.ClaimJob(f.t.Context(), "tls-fixture", time.Minute)
	if err != nil || j.Kind != checkJobKind || j.ID != v.JobID || j.ResourceID != v.CheckID {
		f.t.Fatalf("claim: %v kind %s, status %s, receipt %s", err, j.Kind, v.Status, v.ReceiptStatus)
	}
	return j
}

func (f *checkFixture) recheck() store.Job {
	f.t.Helper()
	v := f.view()
	j, err := RecheckDeployment(f.t.Context(), f.runner.Store, f.user, f.target.ID, v.Version, v.ReceiptID)
	if err != nil {
		f.t.Fatal(err)
	}
	return j
}

func (f *checkFixture) run(observer tlsObserver) DeploymentCheckView {
	f.t.Helper()
	j := f.claim()
	ctx := f.t.Context()
	worker := Worker{Store: f.runner.Store, Lease: time.Minute, Handlers: map[string]Handler{checkJobKind: func(ctx context.Context, j store.Job) (any, error) {
		return f.runner.observeCertificate(ctx, j, observer)
	}}}
	worker.execute(ctx, j)
	return f.view()
}

func TestCertificateCheckMixedGraceTimingAndNewReceipt(t *testing.T) {
	f := setupCheckFixture(t, 15)
	now := time.Now().UTC()
	f.deploy("one", now)
	mixed := f.pki.observer(t, f.pki.current, f.pki.current, f.pki.old)
	v := f.run(mixed)
	if v.ReceiptStatus != "confirmed" || v.Status != "propagating" || v.NextRunAt == nil || !v.NextRunAt.Equal(now.Add(time.Minute)) || len(v.Endpoints) != 3 || v.Endpoints[2].Status != "mismatch" {
		t.Fatal(v)
	}
	var c certificateCheck
	c.CertificateCheckResult = v.CertificateCheckResult
	for offset, want := range map[int]int{1: 3, 3: 10, 10: 15, 15: 0} {
		c.record(v.Endpoints, now.Add(time.Duration(offset)*time.Minute))
		if want == 0 {
			if c.Status != "mismatch" || c.NextRunAt != nil {
				t.Fatal(c.Status)
			}
			continue
		}
		if !c.NextRunAt.Equal(now.Add(time.Duration(want) * time.Minute)) {
			t.Fatal(c.NextRunAt)
		}
	}
	if job := f.recheck(); job.ID != v.JobID {
		t.Fatal("recheck did not expedite existing job")
	}
	if job := f.claim(); job.ID != v.JobID {
		t.Fatal(job.ID)
	} else {
		original := mixed.lookup
		mixed.lookup = func(ctx context.Context, n, h string) ([]netip.Addr, error) {
			f.deploy("two", time.Now().UTC())
			return original(ctx, n, h)
		}
		result, err := f.runner.observeCertificate(t.Context(), job, mixed)
		if err != nil || result.(map[string]string)["status"] != "stale" {
			t.Fatal(result, err)
		}
		if err = f.runner.Store.CompleteJob(t.Context(), job, "succeeded", result, "", "", time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	current := f.view()
	if current.CheckID == v.CheckID || current.ReceiptID != "two" || current.Status != "queued" || len(current.History) != 1 || current.History[0].Status != "stale" {
		t.Fatal(current)
	}
	if checked := f.run(f.pki.observer(t, f.pki.current)); checked.Status != "passed" {
		t.Fatal(checked)
	}
}

func TestCertificateCheckDeduplicatesFailureAndRecovery(t *testing.T) {
	f := setupCheckFixture(t, 0)
	f.deploy("a", time.Now().UTC())
	var first DeploymentCheckView
	for i := range 4 {
		if i > 0 {
			f.recheck()
		}
		observed, expected := f.pki.old, "mismatch"
		if i >= 2 {
			observed, expected = f.pki.current, "passed"
		}
		v := f.run(f.pki.observer(t, f.pki.current, f.pki.current, observed))
		if i == 0 {
			first = v
		}
		if v.Status != expected || first.CheckID != v.CheckID || v.ReceiptStatus != "confirmed" {
			t.Fatal(i, v)
		}
	}
	s := f.runner.Store
	var count int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE owner_id=? AND kind='deployments'", f.user.User.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("recheck started deployments", count, err)
	}
	key := "certificate-check:" + first.CheckID + ":"
	t.Cleanup(func() { s.DB.Exec("DELETE FROM business_events WHERE event_key LIKE ?", key+"%") })
	rows, err := s.DB.Query("SELECT id,payload_ciphertext FROM business_events WHERE event_key LIKE ? ORDER BY event_key", key+"%")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for _, event := range []string{"failed", "recovered"} {
		var id, enc string
		if !rows.Next() || rows.Scan(&id, &enc) != nil {
			t.Fatal("expected event", event)
		}
		var message notifications.Message
		if err = s.Decrypt("business-event:"+id, enc, &message); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(message)
		if message.Event != "certificate_check."+event || strings.Contains(string(raw), "sensitive-material") || strings.Contains(string(raw), "BEGIN CERTIFICATE") {
			t.Fatal("unsafe or wrong event")
		}
	}
	if rows.Next() || rows.Err() != nil {
		t.Fatal("unexpected duplicate event")
	}
}

func TestCertificateCheckFencingCancellationAndInvalidation(t *testing.T) {
	for _, what := range []string{"disabled", "account", "renewed", "chain", "target", "cancelled", "lease", "privilege"} {
		t.Run(what, func(t *testing.T) {
			f := setupCheckFixture(t, 0)
			f.deploy("ok", time.Now().UTC())
			job := f.claim()
			s := f.runner.Store
			ctx := t.Context()
			switch what {
			case "disabled":
				if _, err := ConfigureDeploymentChecks(ctx, s, f.user, f.target.ID, CertificateCheckPolicy{Version: 1}); err != nil {
					t.Fatal(err)
				}
			case "account":
				f.edit(f.account.ID, map[string]any{"_dnsmgr_destination": "new-endpoint"})
			case "renewed":
				f.edit(f.cert.ID, map[string]any{"fingerprint": "renewed"})
			case "chain":
				f.edit(f.cert.ID, map[string]any{"fullchain": f.chain + f.chain})
			case "target":
				if _, err := s.DB.Exec("UPDATE objects SET config_version=config_version+1 WHERE id=?", f.target.ID); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				if err := s.CancelJob(ctx, job.ID); err != nil {
					t.Fatal(err)
				}
			case "lease":
				if _, err := s.DB.Exec("UPDATE jobs SET lease_until=? WHERE id=?", time.Now().UTC().Add(-time.Minute), job.ID); err != nil {
					t.Fatal(err)
				}
			case "privilege":
				if _, err := s.DB.Exec("UPDATE users SET enabled=FALSE WHERE id=?", f.user.User.ID); err != nil {
					t.Fatal(err)
				}
			}
			observer := tlsObserver{lookup: func(context.Context, string, string) ([]netip.Addr, error) {
				t.Fatal("obsolete job reached DNS")
				return nil, nil
			}}
			result, err := f.runner.observeCertificate(ctx, job, observer)
			want := map[string]error{"lease": store.ErrLeaseLost, "cancelled": store.ErrCancelled, "privilege": store.ErrForbidden}[what]
			if !errors.Is(err, want) || err == nil && result.(map[string]string)["status"] != "stale" {
				t.Fatal(result, err)
			}
			if v := f.view(); v.CheckedAt != nil {
				t.Fatal(v)
			}
		})
	}
}

func TestCertificateCheckLegacyRequiresExplicitRecheck(t *testing.T) {
	f := setupCheckFixture(t, 15)
	f.deploy("", time.Now().UTC())
	if v := f.view(); v.ReceiptStatus != "legacy" || v.JobID != "" {
		t.Fatal(v)
	}
	f.recheck()
	if v := f.run(f.pki.observer(t, f.pki.current)); v.Status != "passed" || v.ReceiptStatus != "legacy" {
		t.Fatal(v)
	}
}

func TestCertificateCheckRejectsReducedScopeBeforeConnection(t *testing.T) {
	f := setupCheckFixture(t, 0)
	ctx, s := t.Context(), f.runner.Store
	p := f.user
	p.Token = true
	p.Scopes = []string{"admin"}
	p.TokenHash, _ = store.ID()
	if _, err := s.DB.Exec(`INSERT INTO api_tokens(id,user_id,name,token_hash,scopes,created_at,expires_at) VALUES(?,?,'test',?,'["admin"]',UTC_TIMESTAMP(6),?)`, p.User.ID, p.User.ID, p.TokenHash, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Exec("DELETE FROM api_tokens WHERE id=?", p.User.ID) })
	policy := checkFixturePolicy()
	policy.Version = 1
	if _, err := ConfigureDeploymentChecks(ctx, s, p, f.target.ID, policy); err != nil {
		t.Fatal(err)
	}
	f.deploy("granted", time.Now().UTC())
	job := f.claim()
	if _, err := s.DB.Exec(`UPDATE api_tokens SET scopes='["dns:read"]' WHERE id=?`, p.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.runner.observeCertificate(ctx, job, tlsObserver{lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("revoked token reached DNS")
		return nil, nil
	}}); !errors.Is(err, store.ErrForbidden) {
		t.Fatal(err)
	}
}

func TestCertificateCheckOutboxRecoveryAndDisabledSuppression(t *testing.T) {
	// The dispatcher scans the entire outbox. Keep it isolated from other test channels.
	t.Setenv("TEST_DATABASE_DSN", "")
	t.Setenv("TEST_DATABASE_DSN_FILE", "")
	f := setupCheckFixture(t, 0)
	ctx, s := t.Context(), f.runner.Store
	var calls atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer endpoint.Close()
	raw, _ := json.Marshal(notifications.Channel{Provider: "custom_webhook", Events: []string{"certificate_check.failed", "certificate_check.recovered"}, Config: map[string]string{"url": endpoint.URL, "method": "POST", "body_template": "{{content}}", "content_type": "text/plain"}})
	if _, err := s.SaveObject(ctx, store.Object{Kind: "notification_channels", OwnerID: f.user.User.ID, Name: "TLS notification fixture", Active: true, Data: raw}, true); err != nil {
		t.Fatal(err)
	}
	for n, cert := range []tls.Certificate{f.pki.old, f.pki.current, f.pki.old} {
		f.deploy(fmt.Sprint("attempt-", n), time.Now().UTC())
		v := f.run(f.pki.observer(t, cert))
		if err := f.runner.QueueTerminalEvents(ctx); err != nil {
			t.Fatal(err)
		}
		if n == 2 {
			if _, err := ConfigureDeploymentChecks(ctx, s, f.user, f.target.ID, CertificateCheckPolicy{Version: v.Version}); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			if err := f.runner.DeliverNotifications(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if calls.Load() != int32(min(n+1, 2)) {
			t.Fatal("wrong delivery count", n, calls.Load())
		}
	}
}

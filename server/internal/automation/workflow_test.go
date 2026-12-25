package automation

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	deployprovider "github.com/dns-manager/dnsmgr/server/internal/providers/deploy"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

type workflowFixture struct {
	t *testing.T
	*Runner
	ctx                          context.Context
	p                            store.Principal
	cert, first, second, channel store.Object
}

func workflowFixtureFor(t *testing.T) *workflowFixture {
	t.Helper()
	s := workerStore(t)
	u := workerUser(t, s)
	f := &workflowFixture{t: t, Runner: &Runner{Store: s}, ctx: context.Background(), p: store.Principal{User: u}}
	t.Cleanup(func() {
		s.DB.Exec("DELETE FROM notification_outbox WHERE channel_id=?", f.channel.ID)
		s.DB.Exec("DELETE FROM certificate_workflow_runs WHERE certificate_id=?", f.cert.ID)
		s.DB.Exec("DELETE FROM certificate_workflows WHERE certificate_id=?", f.cert.ID)
		s.DB.Exec("DELETE FROM objects WHERE owner_id=?", u.ID)
	})
	save := func(kind string, payload any) store.Object {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		o, err := s.SaveObject(f.ctx, store.Object{Kind: kind, Name: kind, OwnerID: u.ID, Active: true, Data: raw}, true)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	issuer := save("issuer_accounts", map[string]string{"provider": "fixture"})
	f.cert = save("certificates", CertificateData{AccountID: issuer.ID, Status: "issued", Domains: []string{"edge.example.invalid"}, Fingerprint: "old", PrivateKey: "sensitive-material", Fullchain: "mock certificate chain", AutoRenew: true, NotAfter: time.Now().Add(10 * 24 * time.Hour)})
	account := save("deploy_accounts", DeployAccountData{Config: map[string]string{"opaque": "sensitive-config"}})
	d := DeploymentData{AccountID: account.ID, CertificateID: f.cert.ID, AutoDeploy: true}
	f.first = save("deployments", d)
	f.second = save("deployments", d)
	f.channel = save("notification_channels", map[string]string{"provider": "fixture"})
	return f
}
func (f *workflowFixture) definition(nodes ...WorkflowNode) WorkflowDefinition {
	return WorkflowDefinition{CertificateID: f.cert.ID, CertificateVersion: f.cert.ConfigVersion, Nodes: nodes}
}
func (f *workflowFixture) publish(d WorkflowDefinition, auto bool) WorkflowVersion {
	f.t.Helper()
	v, err := f.CreateWorkflow(f.ctx, f.p, d)
	if err != nil {
		f.t.Fatal(err)
	}
	v, err = f.PublishWorkflow(f.ctx, f.p, v.ID, WorkflowPublishRequest{Revision: v.Revision, Automatic: auto}, false)
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}
func (f *workflowFixture) start(v WorkflowVersion) WorkflowRun {
	f.t.Helper()
	run, err := f.StartWorkflow(f.ctx, f.p, v.ID, WorkflowRunRequest{Revision: v.Revision, RequestID: "test-request-1"})
	if err != nil {
		f.t.Fatal(err)
	}
	return run
}
func (f *workflowFixture) tick(run WorkflowRun) WorkflowRun {
	f.t.Helper()
	// Recreate the runner at every tick to model process loss between nodes.
	r := &Runner{Store: f.Store}
	if err := r.advanceWorkflow(f.ctx, run); err != nil {
		f.t.Fatal(err)
	}
	updated, err := r.workflowRun(f.ctx, run.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	return updated
}
func (f *workflowFixture) claim(id string) store.Job {
	f.t.Helper()
	job, err := f.Store.ClaimJob(f.ctx, "workflow-worker", time.Minute)
	if err != nil || job.ID != id {
		f.t.Fatalf("claim %s, got %s (%v)", id, job.ID, err)
	}
	if err = f.check(f.ctx, job); err != nil {
		f.t.Fatal(err)
	}
	return job
}
func (f *workflowFixture) complete(j store.Job, state string, result any) {
	f.t.Helper()
	if err := f.Store.CompleteJob(f.ctx, j, state, result, "", "", time.Time{}); err != nil {
		f.t.Fatal(err)
	}
}
func (f *workflowFixture) count(query string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.Store.DB.QueryRow(query, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}
func TestCertificateWorkflowValidationAndPreview(t *testing.T) {
	f := workflowFixtureFor(t)
	d := f.definition(WorkflowNode{ID: 1, Kind: "condition", Days: 30, Next: 2}, WorkflowNode{ID: 2, Kind: "renew", Next: 3}, WorkflowNode{ID: 3, Kind: "deploy", TargetID: f.first.ID, TargetVersion: 1, OnFailure: 4}, WorkflowNode{ID: 4, Kind: "notify", TargetID: f.channel.ID, TargetVersion: 1})
	preview, err := f.PreviewWorkflow(f.ctx, d)
	if err != nil || len(preview.Steps) != 3 || !strings.Contains(preview.Steps[0].Message, "命中") {
		t.Fatal(preview, err)
	}
	if f.count("SELECT COUNT(*) FROM jobs WHERE owner_id=?", f.p.User.ID) != 0 || f.count("SELECT COUNT(*) FROM notification_outbox WHERE channel_id=?", f.channel.ID) != 0 || f.count("SELECT COUNT(*) FROM certificate_workflows WHERE certificate_id=?", f.cert.ID) != 0 {
		t.Fatal("preview wrote external intent")
	}
	v := f.publish(d, false)
	cases := map[string]func([]WorkflowNode){
		"cycle": func(n []WorkflowNode) { n[2].Next = 1 }, "unreachable": func(n []WorkflowNode) { n[2].OnFailure = 0 }, "bad expiry": func(n []WorkflowNode) { n[0].Days = 0 }, "invalid reference": func(n []WorkflowNode) { n[1].Next = 99 }, "script": func(n []WorkflowNode) { n[1].Kind = "script" }, "mismatched target": func(n []WorkflowNode) { n[2].TargetID = f.channel.ID }, "stale target": func(n []WorkflowNode) { n[2].TargetVersion = 2 }, "wrong order": func(n []WorkflowNode) { n[0].Otherwise = 3 }, "duplicate node": func(n []WorkflowNode) { n[1].ID = 3 }, "no receipt": func(n []WorkflowNode) { n[2].Kind = "verify" }, "invalid failure": func(n []WorkflowNode) { n[2].OnFailure = 2 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			bad := d
			bad.Nodes = append([]WorkflowNode{}, d.Nodes...)
			mutate(bad.Nodes)
			if _, e := f.CreateWorkflow(f.ctx, f.p, bad); e == nil {
				t.Fatal("validated invalid flow")
			}
		})
	}
	d.Nodes[0].Days = 3
	preview, err = f.PreviewWorkflow(f.ctx, d)
	if err != nil || len(preview.Steps) != 1 || len(preview.Changes) != 1 || !strings.Contains(preview.Steps[0].Message, "未命中") {
		t.Fatal(preview, err)
	}
	v2 := f.publish(d, false)
	run := f.tick(f.start(v2))
	if run.State != "succeeded" || len(run.Steps) != 1 {
		t.Fatal(run)
	}
	if _, err = f.PublishWorkflow(f.ctx, f.p, v.ID, WorkflowPublishRequest{Revision: v.Revision}, false); !errors.Is(err, store.ErrConflict) {
		t.Fatal("stale publication", err)
	}
	old, err := f.workflowVersion(f.ctx, v.ID)
	if err != nil || old.State != "disabled" || old.Definition.Nodes[0].Days != 30 {
		t.Fatal("immutable prior version lost", err)
	}
	if _, err = f.PublishWorkflow(f.ctx, f.p, v.ID, WorkflowPublishRequest{Revision: old.Revision}, false); err != nil {
		t.Fatal(err)
	}
	catalog, err := f.Workflows(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(catalog)
	if strings.Contains(string(raw), "sensitive-") {
		t.Fatal("configuration leaked")
	}
	fixed, err := f.workflowRun(f.ctx, run.ID)
	if err != nil || fixed.Version != 2 || fixed.WorkflowID != v2.ID {
		t.Fatal("history was rewritten")
	}
}

func TestCertificateWorkflowTwoTargetsAndReceiptRecovery(t *testing.T) {
	f := workflowFixtureFor(t)
	ctx := f.ctx
	for _, target := range []store.Object{f.first, f.second} {
		if _, err := ConfigureDeploymentChecks(ctx, f.Store, f.p, target.ID, CertificateCheckPolicy{Enabled: true, Host: "edge.example.invalid", Mode: "strict", Port: 443}); err != nil {
			t.Fatal(err)
		}
	}
	d := f.definition(WorkflowNode{ID: 1, Kind: "condition", Days: 30, Next: 2}, WorkflowNode{ID: 2, Kind: "renew", Next: 3, OnFailure: 7}, WorkflowNode{ID: 3, Kind: "deploy", TargetID: f.first.ID, TargetVersion: 1, Next: 4, OnFailure: 7}, WorkflowNode{ID: 4, Kind: "deploy", TargetID: f.second.ID, TargetVersion: 1, Next: 5, OnFailure: 7}, WorkflowNode{ID: 5, Kind: "verify", TargetID: f.first.ID, TargetVersion: 1, Next: 6, OnFailure: 7}, WorkflowNode{ID: 6, Kind: "verify", TargetID: f.second.ID, TargetVersion: 1, OnFailure: 7}, WorkflowNode{ID: 7, Kind: "notify", TargetID: f.channel.ID, TargetVersion: 1})
	v := f.publish(d, true)
	for _, o := range []store.Object{f.cert, f.first, f.second} {
		if err := f.enqueueDue(ctx, o, Schedule{Mode: "interval", IntervalSeconds: 60}); err != nil {
			t.Fatal(err)
		}
	}
	if f.count("SELECT COUNT(*) FROM jobs WHERE owner_id=?", f.p.User.ID) != 0 {
		t.Fatal("legacy schedule still active")
	}
	if err := f.scheduleWorkflows(ctx); err != nil {
		t.Fatal(err)
	}
	active, err := f.workflowRuns(ctx, " WHERE active_certificate=?", f.cert.ID)
	if err != nil || len(active) != 1 || active[0].Current != 2 {
		t.Fatal(active, err)
	}
	run := f.tick(active[0])
	renew := f.claim(run.step(2).JobID)
	if _, err = f.Store.SaveObjectRuntime(ctx, f.cert, renew, map[string]any{"fingerprint": "issued-generation", "not_after": time.Now().Add(90 * 24 * time.Hour)}, "", nil); err != nil {
		t.Fatal(err)
	}
	f.complete(renew, "succeeded", map[string]string{"fingerprint": "issued-generation"})
	run = f.tick(run)
	for i, target := range []store.Object{f.first, f.second} {
		run = f.tick(run)
		node := i + 3
		job := f.claim(run.step(node).JobID)
		if job.ResourceID != target.ID {
			t.Fatal("wrong deployment")
		}
		info := map[string]any{}
		DeploymentVersion{Chain: deployprovider.ChainDigest("mock certificate chain")}.Save(info)
		if _, err = f.Store.SaveObjectRuntime(ctx, target, job, map[string]any{"deployed_fingerprint": "issued-generation", "deployment_job_id": job.ID, "deployed_certificate_id": f.cert.ID, "last_run": time.Now().UTC(), "info": info}, "", nil); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			f.complete(job, "succeeded", nil)
		} else {
			f.complete(job, "unknown", nil)
			run = f.tick(run)
			if run.State != "paused" || run.Current != 4 || run.step(7) == nil || f.count("SELECT COUNT(*) FROM notification_outbox WHERE channel_id=?", f.channel.ID) != 1 {
				t.Fatal("ambiguity failed to stop", run)
			}
			if _, err = f.ControlWorkflow(ctx, f.p, run.ID, run.Revision, "resume"); !errors.Is(err, store.ErrResultUnknown) {
				t.Fatal("unresolved write resumed", err)
			}
			if _, err = f.PublishWorkflow(ctx, f.p, v.ID, WorkflowPublishRequest{Revision: v.Revision}, true); err == nil {
				t.Fatal("active ownership dropped")
			}
			// Model the administrator resolving the exact child against the provider.
			if _, err = f.Store.DB.Exec("UPDATE jobs SET state='succeeded' WHERE id=? AND state='unknown'", job.ID); err != nil {
				t.Fatal(err)
			}
			if run, err = f.ControlWorkflow(ctx, f.p, run.ID, run.Revision, "resume"); err != nil {
				t.Fatal(err)
			}
		}
		run = f.tick(run)
	}
	for i, target := range []store.Object{f.first, f.second} {
		if err = f.scheduleDeploymentCheck(ctx, target.ID); err != nil {
			t.Fatal(err)
		}
		run = f.tick(run)
		if run.step(5+i).State != "waiting" {
			t.Fatal(run)
		}
		record := func(status string) {
			st, e := deploymentCheck(ctx, f.Store, target.ID)
			if e != nil {
				t.Fatal(e)
			}
			j := f.claim(st.check.JobID)
			st.check.record([]TLSEndpoint{{Status: status}}, time.Now().UTC())
			if e = f.saveCertificateCheck(ctx, j, target.ID, &st.check); e != nil {
				t.Fatal(e)
			}
			f.complete(j, "succeeded", nil)
		}
		if i == 1 {
			record("mismatch")
			run = f.tick(run)
			if run.State != "failed" {
				t.Fatal(run)
			}
			if run, err = f.ControlWorkflow(ctx, f.p, run.ID, run.Revision, "resume"); err != nil {
				t.Fatal(err)
			}
		}
		record("passed")
		run = f.tick(run)
	}
	if run.State != "succeeded" || f.count("SELECT COUNT(*) FROM jobs WHERE owner_id=? AND kind='deployments'", f.p.User.ID) != 2 || f.count("SELECT COUNT(*) FROM jobs WHERE owner_id=? AND kind='certificate_check'", f.p.User.ID) != 3 {
		t.Fatal("replayed a deployment or missed read-only recheck", run)
	}
	if _, err = f.PublishWorkflow(ctx, f.p, v.ID, WorkflowPublishRequest{Revision: v.Revision}, true); err != nil {
		t.Fatal(err)
	}
	for _, o := range []store.Object{f.cert, f.first, f.second} {
		owned, e := f.workflowOwnsSchedule(ctx, o)
		if e != nil || owned {
			t.Fatal("legacy schedule not restored", e)
		}
	}
}

func TestCertificateWorkflowWaitingCancellationAndStaleConfiguration(t *testing.T) {
	f := workflowFixtureFor(t)
	ctx := f.ctx
	d := f.definition(WorkflowNode{ID: 1, Kind: "wait", Seconds: 60, Next: 2}, WorkflowNode{ID: 2, Kind: "deploy", TargetID: f.first.ID, TargetVersion: 1})
	v := f.publish(d, false)
	run := f.start(v)
	if replay := f.start(v); replay.ID != run.ID {
		t.Fatal("duplicate request")
	}
	if _, err := f.StartWorkflow(ctx, f.p, v.ID, WorkflowRunRequest{Revision: v.Revision, RequestID: "test-request-2"}); !errors.Is(err, store.ErrResourceBusy) {
		t.Fatal("parallel run allowed", err)
	}
	run = f.tick(run)
	if run.step(1).Until == nil || f.tick(run).Revision != run.Revision {
		t.Fatal("wait did not persist")
	}
	past := time.Now().Add(-time.Minute)
	run.step(1).Until = &past
	if err := f.saveWorkflowRun(ctx, &run); err != nil {
		t.Fatal(err)
	}
	run = f.tick(f.tick(run))
	child := run.step(2).JobID
	if _, err := f.ControlWorkflow(ctx, f.p, run.ID, run.Revision, "pause"); !errors.Is(err, store.ErrResourceBusy) {
		t.Fatal("paused an active writer", err)
	}
	stale := run
	run, err := f.ControlWorkflow(ctx, f.p, run.ID, run.Revision, "cancel")
	if err != nil || run.State != "cancelled" {
		t.Fatal(err)
	}
	if err = f.saveWorkflowRun(ctx, &stale); !errors.Is(err, store.ErrConflict) {
		t.Fatal("resurrected cancelled run")
	}
	j, err := f.Store.Job(ctx, child)
	if err != nil || j.State != "cancelled" {
		t.Fatal("child remained live", err)
	}
	if _, err = f.Store.SaveObject(ctx, f.first, false); err != nil {
		t.Fatal(err)
	}
	if _, err = f.StartWorkflow(ctx, f.p, v.ID, WorkflowRunRequest{Revision: v.Revision, RequestID: "test-request-3"}); !errors.Is(err, store.ErrConflict) {
		t.Fatal("stale target allowed", err)
	}
}

func TestCertificateWorkflowAutomaticOnceAndAuthority(t *testing.T) {
	f := workflowFixtureFor(t)
	d := f.definition(WorkflowNode{ID: 1, Kind: "condition", Days: 20, Next: 2}, WorkflowNode{ID: 2, Kind: "notify", TargetID: f.channel.ID, TargetVersion: 1})
	v := f.publish(d, true)
	for i := 0; i < 4; i++ {
		if err := f.scheduleWorkflows(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if f.count("SELECT COUNT(*) FROM certificate_workflow_runs WHERE workflow_id=?", v.ID) != 1 || f.count("SELECT COUNT(*) FROM notification_outbox WHERE channel_id=?", f.channel.ID) != 1 {
		t.Fatal("duplicated automatic run")
	}
	if _, err := f.Store.DB.Exec("UPDATE users SET enabled=FALSE WHERE id=?", f.p.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.StartWorkflow(f.ctx, f.p, v.ID, WorkflowRunRequest{RequestID: "new-attempt", Revision: v.Revision}); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("revoked authority", err)
	}
}

func TestCertificateWorkflowRetryKeepsCAIntent(t *testing.T) {
	f := workflowFixtureFor(t)
	ctx := f.ctx
	v := f.publish(f.definition(WorkflowNode{ID: 1, Kind: "renew"}), false)
	run := f.tick(f.start(v))
	child := f.claim(run.step(1).JobID)
	if err := f.Store.CheckpointJob(ctx, child, map[string]string{"stage": "download"}); err != nil {
		t.Fatal(err)
	}
	f.complete(child, "failed", nil)
	run = f.tick(run)
	if run.State != "failed" {
		t.Fatal(run)
	}
	run, err := f.ControlWorkflow(ctx, f.p, run.ID, run.Revision, "resume")
	if err != nil {
		t.Fatal(err)
	}
	if run.State != "running" || len(run.Steps) != 2 || run.step(1).JobID != child.ID {
		t.Fatal("lost job", run)
	}
	resumed := f.claim(child.ID)
	if len(resumed.Checkpoint) == 0 || resumed.FencingToken <= child.FencingToken {
		t.Fatal("lost order intent or fencing")
	}
	if err = f.check(ctx, child); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatal("accepted stale worker", err)
	}
	f.complete(resumed, "succeeded", map[string]string{"fingerprint": "old"})
	run = f.tick(run)
	if run.State != "succeeded" || f.count("SELECT COUNT(*) FROM jobs WHERE owner_id=?", f.p.User.ID) != 1 {
		t.Fatal(run)
	}
}

func TestCertificateWorkflowStaleAutoRunIsVisibleAndBlocked(t *testing.T) {
	f := workflowFixtureFor(t)
	d := f.definition(WorkflowNode{ID: 1, Kind: "condition", Days: 20, Next: 2}, WorkflowNode{ID: 2, Kind: "deploy", TargetID: f.first.ID, TargetVersion: 1})
	v := f.publish(d, true)
	if _, err := f.Store.SaveObject(f.ctx, f.first, false); err != nil {
		t.Fatal(err)
	}
	if err := f.scheduleWorkflows(f.ctx); err != nil {
		t.Fatal(err)
	}
	runs, err := f.workflowRuns(f.ctx, " WHERE workflow_id=?", v.ID)
	if err != nil || len(runs) != 1 || runs[0].State != "blocked" || f.count("SELECT COUNT(*) FROM jobs WHERE owner_id=?", f.p.User.ID) != 0 {
		t.Fatal(err, runs)
	}
}

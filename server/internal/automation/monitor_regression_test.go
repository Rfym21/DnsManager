package automation

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestSyncProxyLine(t *testing.T) {
	for _, tc := range []struct {
		provider, line, want string
		proxied              bool
	}{
		{"cloudflare", "1", "0", false},
		{"aliyunesa", "0", "1", true},
		{"jdcloud", "1", "1", false},
		{"aliyun", "telecom", "telecom", true},
	} {
		record := dns.Record{Line: tc.line, Proxied: tc.proxied}
		syncProxyLine(tc.provider, &record)
		if record.Line != tc.want || record.Proxied != tc.proxied {
			t.Errorf("unexpected %s line %q for proxy=%v", tc.provider, record.Line, tc.proxied)
		}
	}
}

func TestSameMonitorValue(t *testing.T) {
	if !sameMonitorValue("2001:db8::1", "2001:db8:0:0::1") || !sameMonitorValue("WWW.site.invalid.", "www.site.invalid") || sameMonitorValue("192.0.2.2", "192.0.2.1") {
		t.Error("incorrect comparison of observed and configured monitor targets")
	}
}

func TestConditionalMonitorTestEvaluatesDependenciesWithoutNetworkProbe(t *testing.T) {
	s := workerStore(t)
	u := workerUser(t, s)
	ctx := context.Background()
	healthy := true
	raw, _ := json.Marshal(MonitorData{State: MonitorState{Healthy: &healthy, LastProbe: ProbeResult{CheckedAt: time.Now().UTC()}}})
	dependency, err := s.SaveObject(ctx, store.Object{Kind: "monitors", OwnerID: u.ID, Name: "healthy dependency", Active: true, Data: raw}, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(MonitorData{Mode: "conditional", ConditionIDs: []string{dependency.ID}, ConditionThreshold: 0, ProbeSpec: ProbeSpec{Proxy: true}})
	object, err := s.SaveObject(ctx, store.Object{Kind: "monitors", OwnerID: u.ID, Name: "conditional fixture", Active: true, Data: raw}, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Exec("DELETE FROM objects WHERE id IN (?,?)", object.ID, dependency.ID) })
	r := Runner{Store: s}
	job := store.Job{ResourceID: object.ID, OwnerID: u.ID, Payload: json.RawMessage(`{"action":"test"}`)}
	result, err := r.monitor(ctx, job)
	if err != nil || !result.(ProbeResult).Healthy || result.(ProbeResult).Error != "" {
		t.Fatal(result, err)
	}
	stale, _ := json.Marshal(MonitorData{State: MonitorState{Healthy: &healthy, LastProbe: ProbeResult{CheckedAt: time.Now().Add(-time.Hour)}}})
	enc, _ := s.Box.Seal("object:"+dependency.ID, stale)
	s.DB.Exec("UPDATE objects SET data_ciphertext=? WHERE id=?", enc, dependency.ID)
	result, err = r.monitor(ctx, job)
	if err != nil || result.(ProbeResult).Healthy {
		t.Fatal("stale dependency counted healthy", result, err)
	}
	if _, err = s.DB.Exec("UPDATE objects SET active=FALSE WHERE id=?", dependency.ID); err != nil {
		t.Fatal(err)
	}
	result, err = r.monitor(ctx, job)
	if err != nil || result.(ProbeResult).Healthy {
		t.Fatal("inactive dependency counted healthy", result, err)
	}
}

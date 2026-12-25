package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/notifications"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestAuditRetryEvent(t *testing.T) {
	t.Setenv("TEST_DATABASE_DSN", "")
	a := testAPI(t)
	ctx := context.Background()
	u, token, csrf := testUser(t, a, "admin")
	s := a.Store
	j, e := s.CreateJob(ctx, store.Job{Kind: "deployments", OwnerID: u.ID, Payload: []byte("{}")})
	if e != nil {
		t.Fatal(e)
	}
	for _, status := range []string{"failed", "failed", "succeeded"} {
		c, e := s.ClaimJob(ctx, "audit", time.Minute)
		if e != nil || c.ID != j.ID {
			t.Fatal(e)
		}
		if e = s.CheckpointJob(ctx, c, map[string]string{"step": "ready"}); e != nil {
			t.Fatal(e)
		}
		if e = s.CompleteJob(ctx, c, status, map[string]string{"status": status}, "", "", time.Time{}); e != nil {
			t.Fatal(e)
		}
		if status == "failed" {
			w := requestAPI(a, "POST", "/api/v1/jobs/"+j.ID+"/retry", token, csrf, map[string]any{})
			if w.Code != 202 {
				t.Fatal(w.Code, w.Body.String())
			}
			current, e := s.Job(ctx, j.ID)
			if e != nil {
				t.Fatal(e)
			}
			if current.State != "queued" || len(current.Result) != 0 || len(current.Checkpoint) == 0 || current.Attempt != 0 {
				t.Fatalf("unexpected retry state %s, result %q, checkpoint %q", current.State, current.Result, current.Checkpoint)
			}
		}
	}
	current, e := s.Job(ctx, j.ID)
	if e != nil {
		t.Fatal(e)
	}
	if current.State != "succeeded" {
		t.Fatalf("final job state %s", current.State)
	}
	rows, e := s.DB.QueryContext(ctx, "SELECT id,payload_ciphertext FROM business_events WHERE event_key LIKE ?", "job:"+j.ID+"%")
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	seen := []string{}
	for rows.Next() {
		var id, enc string
		if e = rows.Scan(&id, &enc); e != nil {
			t.Fatal(e)
		}
		var msg notifications.Message
		if e = s.Decrypt("business-event:"+id, enc, &msg); e != nil {
			t.Fatal(e)
		}
		seen = append(seen, msg.Event)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	if len(seen) != 3 || strings.Count(strings.Join(seen, ","), "deployment.failed") != 2 || !strings.Contains(strings.Join(seen, ","), "deployment.succeeded") {
		t.Errorf("expected two failures and one success, got %v", seen)
	}
}

type jobHistoryRecorder struct {
	*httptest.ResponseRecorder
	afterFlush func()
}

func (w *jobHistoryRecorder) Flush() {
	w.ResponseRecorder.Flush()
	if w.afterFlush != nil {
		w.afterFlush()
		w.afterFlush = nil
	}
}

func TestAuditJobHistory(t *testing.T) {
	t.Setenv("TEST_DATABASE_DSN", "")
	a := testAPI(t)
	ctx := context.Background()
	u, token, _ := testUser(t, a, "admin")
	s := a.Store
	j, e := s.CreateJob(ctx, store.Job{Kind: "schedules", OwnerID: u.ID, Payload: []byte("{}")})
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.ClaimJob(ctx, "audit", time.Minute)
	if e != nil || c.ID != j.ID {
		t.Fatal(e)
	}
	for i := 0; i < 205; i++ {
		if e = s.AddJobEvent(ctx, c, "info", "audit", i); e != nil {
			t.Fatal(e)
		}
	}
	if e = s.CompleteJob(ctx, c, "succeeded", nil, "", "", time.Time{}); e != nil {
		t.Fatal(e)
	}
	get := func(tail string) []store.JobEvent {
		t.Helper()
		var page struct{ Items []store.JobEvent }
		r := requestAPI(a, "GET", "/api/v1/jobs/"+j.ID+"/logs"+tail, token, "", nil)
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil {
			t.Fatal(r.Code)
		}
		return page.Items
	}
	first := get("")
	if len(first) != 200 {
		t.Fatalf("first log page has %d entries", len(first))
	}
	rest := get("?after=" + first[199].ID)
	if len(rest) != 5 {
		t.Fatalf("remaining log page has %d entries", len(rest))
	}
	stream := func(query, last string, afterFlush func()) string {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/v1/jobs/"+j.ID+"/events"+query, nil)
		r.AddCookie(&http.Cookie{Name: "dnsmgr_session", Value: token})
		r.Header.Set("Last-Event-ID", last)
		w := &jobHistoryRecorder{httptest.NewRecorder(), afterFlush}
		a.Router.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	check := func(body string, expected []store.JobEvent) {
		t.Helper()
		for i, event := range expected {
			frame, next, ok := strings.Cut(body, "\n\n")
			if !ok || !strings.HasPrefix(frame, "id: "+event.ID+"\nevent: log\n") {
				t.Fatalf("expected log %s at index %d, got %s", event.ID, i, frame)
			}
			body = next
		}
		if !strings.HasPrefix(body, "event: progress\n") || strings.Count(body, "event: ") != 1 || !strings.Contains(body, "\"state\":\"succeeded\"") {
			t.Fatalf("expected one final progress event, got %s", body)
		}
	}
	check(stream("", "", nil), append(first, rest...))
	check(stream("?after="+first[199].ID, "", nil), rest)
	check(stream("?after="+first[0].ID, rest[1].ID, nil), rest[2:])
	interrupted := stream("", "", func() {
		if _, err := s.DB.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=?", u.ID); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Count(interrupted, "event: log") != len(first) || strings.Contains(interrupted, "event: progress") {
		t.Error("continued streaming after session revocation")
	}
}

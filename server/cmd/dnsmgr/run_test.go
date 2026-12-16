package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestCombinedCommandProcess(t *testing.T) {
	if os.Getenv("DNSMGR_TEST_COMBINED_PROCESS") == "1" {
		os.Args = []string{"dnsmgr"}
		if err := run(); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if runtime.GOOS == "windows" {
		t.Skip("SIGTERM shutdown is checked on Unix")
	}
	dir := t.TempDir()
	dsn := "sqlite:" + filepath.Join(dir, "combined.sqlite")
	dsnFile, keyFile := filepath.Join(dir, "dsn"), filepath.Join(dir, "master.key")
	if err := os.WriteFile(dsnFile, []byte(dsn), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCombinedCommandProcess$")
	cmd.Env = append(os.Environ(), "DNSMGR_TEST_COMBINED_PROCESS=1", "DATABASE_DSN_FILE="+dsnFile, "MASTER_KEY_FILE="+keyFile, "STATE_DIR="+dir, "LISTEN_ADDR="+address, "PUBLIC_URL=http://"+address, "WORKER_CONCURRENCY=1", "SETUP_TOKEN_FILE=", "SETUP_TOKEN=")
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	waited := false
	t.Cleanup(func() {
		if !waited {
			cmd.Process.Kill()
			<-done
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := &http.Client{Timeout: time.Second}
	for {
		response, err := client.Get("http://" + address + "/health/ready")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case err := <-done:
			waited = true
			t.Fatalf("combined command exited before ready: %v", err)
		case <-ctx.Done():
			t.Fatal("combined command did not initialize a fresh database")
		case <-time.After(20 * time.Millisecond):
		}
	}
	box, err := cryptobox.LoadOrCreate(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(ctx, dsn, box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	credential, err := cryptobox.RandomHex(16)
	if err != nil {
		t.Fatal(err)
	}
	user, err := s.Install(ctx, "combined-test", credential)
	if err != nil {
		t.Fatal("default command did not migrate database", err)
	}
	delivered := make(chan struct{}, 1)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var message struct{ Event string }
		if json.NewDecoder(r.Body).Decode(&message) != nil || message.Event != "test" {
			w.WriteHeader(400)
			return
		}
		delivered <- struct{}{}
		w.WriteHeader(200)
	}))
	defer remote.Close()
	data, _ := json.Marshal(map[string]any{"provider": "webhook", "config": map[string]string{"url": remote.URL}, "events": []string{"manual-test-only"}})
	channel, err := s.SaveObject(ctx, store.Object{Kind: "notification_channels", Name: "local fixture", OwnerID: user.ID, Data: data, Active: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.CreateJob(ctx, store.Job{Kind: channel.Kind, ResourceID: channel.ID, OwnerID: user.ID, Payload: json.RawMessage("{\"action\":\"test\"}"), Submission: store.Submission(store.Principal{User: user})})
	if err != nil {
		t.Fatal(err)
	}
	for {
		current, err := s.Job(ctx, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if current.State == "succeeded" {
			break
		}
		if current.State == "failed" || current.State == "unknown" {
			t.Fatalf("combined worker result: %s %s", current.State, current.ErrorMessage)
		}
		select {
		case <-ctx.Done():
			t.Fatal("combined worker did not complete the notification task")
		case <-time.After(20 * time.Millisecond):
		}
	}
	select {
	case <-delivered:
	default:
		t.Fatal("no notification delivered to local fixture")
	}
	var workers int
	if err = s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM worker_heartbeats").Scan(&workers); err != nil || workers != 1 {
		t.Fatal("combined worker heartbeat missing", workers, err)
	}
	if err = cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		waited = true
		if err != nil {
			t.Fatal("SIGTERM did not stop cleanly", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("combined command did not stop after SIGTERM")
	}
}

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestVersionCommandDoesNotLoadConfiguration(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "private-state", "master.key")
	t.Setenv("DATABASE_DSN_FILE", filepath.Join(dir, "missing-dsn"))
	t.Setenv("MASTER_KEY_FILE", keyPath)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	args, stdout, previousVersion, logger := os.Args, os.Stdout, version, slog.Default()
	t.Cleanup(func() {
		os.Args, os.Stdout, version = args, stdout, previousVersion
		slog.SetDefault(logger)
		reader.Close()
		writer.Close()
	})
	os.Args, os.Stdout, version = []string{"dnsmgr", "version"}, writer, "2.21-test"
	if err := run(); err != nil {
		t.Fatalf("version command reached configuration: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if string(output) != "dnsmgr 2.21-test\n" {
		t.Fatalf("version output = %q", output)
	}
	if _, err := os.Stat(filepath.Dir(keyPath)); !os.IsNotExist(err) {
		t.Fatalf("version command touched state directory: %v", err)
	}
}

func TestRemovedMigrationCommandDoesNotLoadConfiguration(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "private-state", "master.key")
	t.Setenv("DATABASE_DSN_FILE", filepath.Join(dir, "missing-dsn"))
	t.Setenv("MASTER_KEY_FILE", keyPath)
	args := os.Args
	t.Cleanup(func() { os.Args = args })
	os.Args = []string{"dnsmgr", "migration", "export"}
	if err := run(); err == nil || err.Error() != `unknown command "migration"` {
		t.Fatalf("removed command reached configuration: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(keyPath)); !os.IsNotExist(err) {
		t.Fatalf("removed command touched state directory: %v", err)
	}
}

func TestServeHTTPRunsAndStopsBackgroundProcess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &http.Server{Addr: "127.0.0.1:0", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })}
	started := make(chan struct{})
	var stopped atomic.Bool
	done := make(chan error, 1)
	go func() {
		done <- serveHTTP(ctx, server, func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			stopped.Store(true)
			return nil
		})
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("combined background process did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("combined server did not stop")
	}
	if !stopped.Load() {
		t.Fatal("background process did not receive shutdown")
	}
}

func TestServeHTTPRejectsBusyPortBeforeStartingWorker(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var started atomic.Bool
	err = serveHTTP(context.Background(), &http.Server{Addr: listener.Addr().String()}, func(context.Context) error {
		started.Store(true)
		return nil
	})
	if err == nil || started.Load() {
		t.Fatal("busy port must prevent background work", err)
	}
}

func TestServeHTTPStopsWhenWorkerExits(t *testing.T) {
	for _, workerErr := range []error{nil, errors.New("worker failed")} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := serveHTTP(ctx, &http.Server{Addr: "127.0.0.1:0"}, func(context.Context) error { return workerErr })
		cancel()
		if err == nil {
			t.Fatal("unexpected worker exit must stop the server")
		}
		if workerErr != nil && !errors.Is(err, workerErr) {
			t.Fatal("lost worker failure", err)
		}
	}
}

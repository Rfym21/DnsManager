package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/config"
	"github.com/dns-manager/dnsmgr/server/internal/httpapi"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

// version is set by release builds using -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(); err != nil {
		slog.Error("command failed", "message", err.Error())
		os.Exit(1)
	}
}
func run() error {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	flags := flag.NewFlagSet("dnsmgr", flag.ContinueOnError)
	if err := flags.Parse(os.Args[1:]); err != nil {
		return err
	}
	command := "run"
	if flags.NArg() > 0 {
		command = flags.Arg(0)
	}
	if command == "version" {
		fmt.Printf("dnsmgr %s\n", version)
		return nil
	}
	var archive backupOptions
	var err error
	switch command {
	case "backup", "restore":
		archive, err = parseBackupOptions(flags.Args())
		if err != nil {
			return err
		}
	case "run", "serve", "worker", "migrate", "recover":
	default:
		return fmt.Errorf("unknown command %q", command)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	// Opening a SQLite DSN normally creates the file. A typo in a backup or
	// restore command, including a preview, must not initialize a new target.
	if (command == "backup" || command == "restore") && strings.HasPrefix(strings.ToLower(cfg.DSN), "sqlite:") {
		path := filepath.FromSlash(cfg.DSN[len("sqlite:"):])
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			return errors.New("backup and restore require an existing migrated SQLite database")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s, err := store.OpenWithKeyFile(ctx, cfg.DSN, store.OpenOptions{
		MasterKeyFile: cfg.MasterKeyFile,
		Migrate:       command == "run" || command == "migrate",
		StartService:  command == "run" || command == "serve" || command == "worker",
	})
	if err != nil {
		return err
	}
	defer s.Close()
	if command == "backup" || command == "restore" {
		return archive.execute(ctx, s, s.Box)
	}
	if command == "recover" {
		return recoverUser(ctx, s, flags.Args()[1:])
	}
	if command == "migrate" {
		slog.Info("schema migrations completed")
		return nil
	}
	if command == "run" {
		slog.Info("database schema ready")
		return runCombined(ctx, s, cfg)
	}
	if command == "worker" {
		return runWorker(ctx, s, cfg)
	}
	return serveHTTP(ctx, newHTTPServer(s, cfg), nil)
}

func newWorker(s *store.Store, cfg config.Config) *automation.Worker {
	runner := &automation.Runner{Store: s}
	handlers := runner.Handlers()
	for kind, handler := range runner.CertificateHandlers() {
		handlers[kind] = handler
	}
	for kind, handler := range runner.NotificationHandlers() {
		handlers[kind] = handler
	}
	return &automation.Worker{Store: s, Concurrency: cfg.WorkerConcurrency, Handlers: handlers, Schedule: runner.Tick}
}

func runWorker(ctx context.Context, s *store.Store, cfg config.Config) error {
	slog.Info("worker started", "concurrency", cfg.WorkerConcurrency)
	return newWorker(s, cfg).Run(ctx)
}

// runCombined serves HTTP and drains background jobs in one process.
func runCombined(ctx context.Context, s *store.Store, cfg config.Config) error {
	return serveHTTP(ctx, newHTTPServer(s, cfg), func(ctx context.Context) error {
		return runWorker(ctx, s, cfg)
	})
}

func newHTTPServer(s *store.Store, cfg config.Config) *http.Server {
	api := httpapi.New(s, cfg)
	api.Version = version
	return &http.Server{Addr: cfg.Listen, Handler: api.Router, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 1 << 20}
}

func serveHTTP(ctx context.Context, server *http.Server, background func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return nil
	}
	// Bind before starting jobs, so a port conflict cannot execute queued work.
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return fmt.Errorf("HTTP listener: %w", err)
	}
	defer listener.Close()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var workerDone chan error
	if background != nil {
		workerDone = make(chan error, 1)
		go func() { workerDone <- background(runCtx) }()
	}

	serverDone := make(chan error, 1)
	go func() {
		slog.Info("API listening", "address", listener.Addr().String())
		serverDone <- server.Serve(listener)
	}()

	var runErr error
	workerExited, serverExited := background == nil, false
	select {
	case err := <-workerDone:
		workerExited = true
		if ctx.Err() == nil {
			if err == nil {
				runErr = errors.New("background worker stopped unexpectedly")
			} else {
				runErr = fmt.Errorf("background worker: %w", err)
			}
		}
	case err := <-serverDone:
		serverExited = true
		if ctx.Err() == nil && !errors.Is(err, http.ErrServerClosed) {
			runErr = fmt.Errorf("HTTP server: %w", err)
		}
	case <-ctx.Done():
	}

	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		runErr = errors.Join(runErr, fmt.Errorf("HTTP shutdown: %w", err))
		_ = server.Close()
	}
	if !serverExited {
		select {
		case err := <-serverDone:
			if !errors.Is(err, http.ErrServerClosed) {
				runErr = errors.Join(runErr, err)
			}
		case <-shutdownCtx.Done():
			runErr = errors.Join(runErr, fmt.Errorf("HTTP shutdown wait: %w", shutdownCtx.Err()))
			_ = server.Close()
		}
	}
	if !workerExited {
		select {
		case err := <-workerDone:
			if err != nil && ctx.Err() == nil {
				runErr = errors.Join(runErr, fmt.Errorf("background worker: %w", err))
			}
		case <-shutdownCtx.Done():
			runErr = errors.Join(runErr, fmt.Errorf("background worker shutdown: %w", shutdownCtx.Err()))
		}
	}
	return runErr
}

package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/backup"
	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func auditOpen(t *testing.T, file, state string) (*store.Store, *cryptobox.Box) {
	t.Helper()
	b, e := cryptobox.LoadOrCreate(filepath.Join(state, "master.key"))
	if e != nil {
		t.Fatal(e)
	}
	s, e := store.Open(context.Background(), "sqlite:"+file, b)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	if e = s.Migrate(context.Background()); e != nil {
		t.Fatal(e)
	}
	return s, b
}

func TestAuditRestorePositionals(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	source, b := auditOpen(t, filepath.Join(tmp, "source.sqlite"), tmp)
	arc := filepath.Join(tmp, "archive.enc")
	if e := source.SaveSetting(ctx, "sample", "audit"); e != nil {
		t.Fatal(e)
	}
	if e := backupCommand(ctx, source, b, []string{"backup", "--archive", arc, "--go-frozen"}); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"valid", []string{"--go-frozen=true", "--dry-run"}},
		{"space", []string{"--go-frozen", "true", "--dry-run"}},
		{"extra", []string{"--go-frozen", "extra", "--dry-run"}},
		{"trailing", []string{"--go-frozen", "--dry-run", "extra"}},
		{"separator", []string{"--go-frozen", "--", "--dry-run"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, targetBox := auditOpen(t, filepath.Join(tmp, tc.name+".sqlite"), tmp)
			err := backupCommand(ctx, target, targetBox, append([]string{"restore", "--archive", arc}, tc.args...))
			var count int
			if e := target.DB.QueryRow("SELECT COUNT(*) FROM settings").Scan(&count); e != nil {
				t.Fatal(e)
			}
			if count != 0 {
				t.Error("dry run changed target")
			}
			if tc.name == "valid" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "positional") {
				t.Fatalf("unexpected arguments were not rejected: %v", err)
			}
		})
	}
}

func TestArchiveCLIRejectsBeforeInitialization(t *testing.T) {
	dir := t.TempDir()
	args, logger := os.Args, slog.Default()
	t.Cleanup(func() {
		os.Args = args
		slog.SetDefault(logger)
	})
	dsn := filepath.Join(dir, "dsn")
	t.Setenv("DATABASE_DSN_FILE", dsn)
	t.Setenv("SETUP_TOKEN_FILE", "")
	t.Setenv("PUBLIC_URL", "http://localhost")
	t.Setenv("WORKER_CONCURRENCY", "1")
	t.Setenv("MASTER_KEY_FILE", filepath.Join(dir, "state", "master.key"))
	for _, command := range []string{"backup", "restore"} {
		os.Args = []string{"dnsmgr", command, "--archive", filepath.Join(dir, "archive.enc"), "--go-frozen", "true", "--dry-run"}
		if err := run(); err == nil || !strings.Contains(err.Error(), "positional") {
			t.Fatalf("%s reached configuration with trailing arguments: %v", command, err)
		}
	}
	db := filepath.Join(dir, "state", "missing.sqlite")
	if err := os.WriteFile(dsn, []byte("sqlite:"+db), 0600); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"dnsmgr", "restore", "--archive", filepath.Join(dir, "archive.enc"), "--go-frozen", "--dry-run"}
	if err := run(); err == nil {
		t.Fatal("preview accepted missing target")
	}
	if _, err := os.Stat(filepath.Dir(db)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview created state for a missing database: %v", err)
	}
}

func TestArchiveCLIRoundTripWithMissingAndMismatchedVolumes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	args, logger := os.Args, slog.Default()
	t.Cleanup(func() {
		os.Args = args
		slog.SetDefault(logger)
	})
	dsn := filepath.Join(dir, "dsn")
	t.Setenv("DATABASE_DSN_FILE", dsn)
	t.Setenv("SETUP_TOKEN_FILE", "")
	t.Setenv("PUBLIC_URL", "http://localhost")
	t.Setenv("WORKER_CONCURRENCY", "1")
	t.Setenv("LISTEN_ADDR", "invalid-listen-addr")
	setDatabase := func(name string) string {
		t.Helper()
		path := filepath.Join(dir, name+".sqlite")
		if err := os.WriteFile(dsn, []byte("sqlite:"+path), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	command := func(args ...string) error {
		os.Args = append([]string{"dnsmgr"}, args...)
		return run()
	}
	key := filepath.Join(dir, "master.key")
	t.Setenv("MASTER_KEY_FILE", key)
	source, _ := auditOpen(t, setDatabase("source"), dir)
	if err := source.SaveSetting(ctx, "sample", "value"); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "archive.enc")
	missing := filepath.Join(dir, "missing.key")
	t.Setenv("MASTER_KEY_FILE", missing)
	if err := command("backup", "--archive", archive, "--go-frozen"); err == nil {
		t.Fatal("backup ran with a missing key")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup created a replacement key: %v", err)
	}
	if _, err := cryptobox.LoadOrCreate(missing); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"run", "serve", "migrate"} {
		if err := command(name); !errors.Is(err, store.ErrMasterKeyMismatch) {
			t.Fatalf("%s passed the key check with a different volume: %v", name, err)
		}
	}
	t.Setenv("MASTER_KEY_FILE", key)
	if err := command("backup", "--archive", archive, "--go-frozen"); err != nil {
		t.Fatal(err)
	}
	targetPath := setDatabase("target")
	if err := command("migrate"); err != nil {
		t.Fatal(err)
	}
	target, err := store.Open(ctx, "sqlite:"+targetPath, source.Box)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err := command("restore", "--archive", archive, "--go-frozen", "--dry-run"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := target.DB.QueryRow("SELECT COUNT(*) FROM settings").Scan(&count); err != nil || count != 0 {
		t.Fatalf("migrate or preview wrote application rows: %d, %v", count, err)
	}
	if err := command("restore", "--archive", archive, "--go-frozen"); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := target.Setting(ctx, "sample", &got); err != nil || got != "value" {
		t.Fatalf("restored value was unreadable: %v", err)
	}
}

func TestAuditStateVolume(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	file := filepath.Join(tmp, "sample.sqlite")
	s1, _ := auditOpen(t, file, filepath.Join(tmp, "first"))
	if err := s1.SaveSetting(ctx, "first", "value1"); err != nil {
		t.Fatal(err)
	}
	if _, _, e := backup.Capture(ctx, s1, true); e != nil {
		t.Fatal(e)
	}
	dsn := "sqlite:" + file
	missing := filepath.Join(tmp, "second", "master.key")
	opts := store.OpenOptions{MasterKeyFile: missing, Migrate: true, StartService: true}
	if bad, err := store.OpenWithKeyFile(ctx, dsn, opts); bad != nil || err == nil {
		t.Fatalf("missing key permitted startup: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(missing)); !os.IsNotExist(err) {
		t.Fatalf("missing volume was initialized: %v", err)
	}
	wrong, err := cryptobox.LoadOrCreate(missing)
	if err != nil {
		t.Fatal(err)
	}
	if bad, err := store.Open(ctx, dsn, wrong); bad != nil || !errors.Is(err, store.ErrMasterKeyMismatch) {
		t.Fatalf("wrong key permitted opening an unbound database: %v", err)
	}
	if bad, err := store.OpenWithKeyFile(ctx, dsn, opts); bad != nil || !errors.Is(err, store.ErrMasterKeyMismatch) {
		t.Fatalf("wrong key permitted startup: %v", err)
	}
	if _, report, err := backup.Capture(ctx, s1, true); err != nil || report.Counts["settings"] != 1 {
		t.Fatalf("failed startup changed existing data: %v (%v)", report.Counts, err)
	}
	opts.MasterKeyFile = filepath.Join(tmp, "first", "master.key")
	service, err := store.OpenWithKeyFile(ctx, dsn, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	var value string
	if err = service.Setting(ctx, "first", &value); err != nil || value != "value1" {
		t.Fatalf("original key failed to recover setting: %v", err)
	}
	if bad, err := store.Open(ctx, dsn, wrong); bad != nil || !errors.Is(err, store.ErrMasterKeyMismatch) {
		t.Fatalf("wrong key permitted opening a bound database: %v", err)
	}
	if _, report, err := backup.Capture(ctx, service, true); err != nil || report.Counts["settings"] != 2 {
		t.Fatalf("failed to capture bound database: %v (%v)", report.Counts, err)
	}
}

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/migrations"
	"github.com/pressly/goose/v3"
)

func TestMasterKeyChecksLegacyJobsBeforeMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dsn := "sqlite:" + filepath.Join(dir, "old.sqlite")
	db, err := database.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	files, err := migrations.FilesFor("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, db.Raw(), files)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = provider.UpTo(ctx, 1); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "original.key")
	box, err := cryptobox.LoadOrCreate(key)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := box.Seal("job-payload:old", []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO jobs(id,kind,resource_id,owner_id,payload_ciphertext,next_run_at,created_at,updated_at) VALUES('old','schedules','object','owner',?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))", payload); err != nil {
		t.Fatal(err)
	}
	opts := OpenOptions{MasterKeyFile: filepath.Join(dir, "wrong.key"), Migrate: true, StartService: true}
	if _, err = cryptobox.LoadOrCreate(opts.MasterKeyFile); err != nil {
		t.Fatal(err)
	}
	if bad, err := OpenWithKeyFile(ctx, dsn, opts); bad != nil || !errors.Is(err, ErrMasterKeyMismatch) {
		t.Fatalf("old job was not checked: %v", err)
	}
	if version, err := provider.GetDBVersion(ctx); err != nil || version != 1 {
		t.Fatalf("wrong key changed schema: version=%d, err=%v", version, err)
	}
	opts.MasterKeyFile = key
	s, err := OpenWithKeyFile(ctx, dsn, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if job, err := s.Job(ctx, "old"); err != nil || string(job.Payload) != "{}" {
		t.Fatalf("legacy job unreadable after migration: %v", err)
	}
	if err = s.SaveSetting(ctx, MasterKeySetting, false); err == nil {
		t.Fatal("internal binding was editable")
	}
}

func TestMasterKeyRejectsMixedRowsWithoutBinding(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dsn := "sqlite:" + filepath.Join(dir, "mixed.sqlite")
	keys := []string{filepath.Join(dir, "first.key"), filepath.Join(dir, "second.key")}
	s, err := OpenWithKeyFile(ctx, dsn, OpenOptions{MasterKeyFile: keys[0], Migrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i, key := range keys {
		box, err := cryptobox.LoadOrCreate(key)
		if err != nil {
			t.Fatal(err)
		}
		name := []string{"first", "second"}[i]
		ciphertext, err := box.Seal("setting:"+name, []byte("true"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.DB.Exec("INSERT INTO settings(name,ciphertext,updated_at) VALUES(?,?,UTC_TIMESTAMP(6))", name, ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range keys {
		opts := OpenOptions{MasterKeyFile: key, StartService: true}
		if bad, err := OpenWithKeyFile(ctx, dsn, opts); bad != nil || !errors.Is(err, ErrMasterKeyMismatch) {
			t.Fatalf("mixed keys permitted startup: %v", err)
		}
	}
	var count int
	if err = s.DB.QueryRow("SELECT COUNT(*) FROM settings").Scan(&count); err != nil || count != 2 {
		t.Fatalf("failed key verification added a binding: %d, %v", count, err)
	}
}

func TestMasterKeyConcurrentServiceStartup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dsn := "sqlite:" + filepath.Join(dir, "new.sqlite")
	first, err := OpenWithKeyFile(ctx, dsn, OpenOptions{MasterKeyFile: filepath.Join(dir, "initial.key"), Migrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	results := make(chan error, 2)
	for _, file := range []string{"a.key", "b.key"} {
		key := filepath.Join(dir, file)
		if _, err := cryptobox.LoadOrCreate(key); err != nil {
			t.Fatal(err)
		}
		go func() {
			s, err := OpenWithKeyFile(ctx, dsn, OpenOptions{MasterKeyFile: key, StartService: true})
			if s != nil {
				s.Close()
			}
			results <- err
		}()
	}
	successes := 0
	for range 2 {
		err = <-results
		if err == nil {
			successes++
		} else if !errors.Is(err, ErrMasterKeyMismatch) {
			t.Errorf("unexpected startup error: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("%d distinct keys accepted for the same service", successes)
	}
	missing := filepath.Join(dir, "missing.key")
	if bad, err := OpenWithKeyFile(ctx, dsn, OpenOptions{MasterKeyFile: missing, Migrate: true}); bad != nil || err == nil {
		t.Fatalf("migration with lost key succeeded: %v", err)
	}
	if _, err = os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("migration generated a replacement key: %v", err)
	}
}

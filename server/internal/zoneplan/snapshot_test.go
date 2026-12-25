package zoneplan

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/backup"
	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan/dnsfixture"
	"github.com/dns-manager/dnsmgr/server/migrations"
	"github.com/pressly/goose/v3"
)

func TestZonePlanEncryptedSnapshotRetention(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	d := addDomain(t, s, "cloudflare")
	other := addDomain(t, s, "dnspod")
	records := dnsfixture.Records(1001)
	records[0].Type = "TXT"
	records[0].Value = "  private-test-token  "
	original, err := Capture(ctx, s, d, dnsfixture.New(d.Provider, records), "manual")
	if err != nil || original.PageCount != 11 || original.RecordCount != 1001 || original.SizeBytes <= 0 || original.CompletedAt == nil {
		t.Fatal(original.ID, err)
	}
	repeat, err := Save(ctx, s, d, records, "scheduled")
	if err != nil || repeat.SizeBytes != 0 || repeat.Generation <= original.Generation {
		t.Fatal(err)
	}
	var chunks int
	if err = s.DB.QueryRow("SELECT COUNT(*) FROM zone_snapshot_chunks").Scan(&chunks); err != nil || chunks != 4 {
		t.Fatal(chunks, err)
	}
	used, err := Usage(ctx, s)
	if err != nil || used != original.SizeBytes {
		t.Fatal(used, err)
	}
	if _, err = Load(ctx, s, other.ID, original.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("cross-account access", err)
	}
	for range 2 {
		if err = Reference(ctx, s, repeat.ID, "plan", "pending"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.DB.Exec("DELETE FROM zone_snapshots WHERE id=?", repeat.ID); err == nil {
		t.Fatal("deleted referenced snapshot")
	}
	if _, err = s.DB.Exec("DELETE FROM zone_snapshots WHERE id=?", original.ID); err != nil {
		t.Fatal(err)
	}
	if err = Prune(ctx, s); err != nil {
		t.Fatal(err)
	}
	got, err := Latest(ctx, s, d.ID)
	if err != nil || got.ID != repeat.ID || !reflect.DeepEqual(got.Records, original.Records) {
		t.Fatal(got.ID, err)
	}
	raw, err := json.Marshal(got)
	if err != nil || bytes.Contains(raw, []byte("private-test-token")) {
		t.Fatal("snapshot JSON leaks data")
	}
	var plain int
	if err = s.DB.QueryRow("SELECT COUNT(*) FROM zone_snapshot_chunks WHERE data_ciphertext LIKE '%private-test-token%'").Scan(&plain); err != nil || plain != 0 {
		t.Fatal(plain, err)
	}
	if err = Release(ctx, s, repeat.ID, "plan", "pending"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec("DELETE FROM zone_snapshots WHERE id=?", repeat.ID); err != nil {
		t.Fatal(err)
	}
	if err = Prune(ctx, s); err != nil {
		t.Fatal(err)
	}
	if usage, err := Usage(ctx, s); err != nil || usage != 0 {
		t.Fatal(usage, err)
	}
}

func TestZonePlanInterruptedAndStaleCapture(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	d := addDomain(t, s, "cloudflare")
	old := dnsfixture.New(d.Provider, dnsfixture.Records(1))
	var latest Snapshot
	old.Fault = func(call int, _ dns.ListOptions, _ *dns.RecordPage) error {
		if call == 1 {
			var id string
			if err := s.DB.QueryRow("SELECT id FROM zone_snapshots WHERE status='collecting'").Scan(&id); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(ctx, s, d.ID, id); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("pending version readable", err)
			}
			var err error
			latest, err = Save(ctx, s, d, dnsfixture.Records(2), "manual")
			if err != nil {
				t.Fatal(err)
			}
		}
		return nil
	}
	late, err := Capture(ctx, s, d, old, "plan")
	if !errors.Is(err, ErrIncomplete) || late.Status != "incomplete" || late.Generation >= latest.Generation {
		t.Fatal(err)
	}
	if _, err = Save(ctx, s, d, dnsfixture.Records(3), "cluster"); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	old.Fault = func(_ int, _ dns.ListOptions, _ *dns.RecordPage) error { cancel(); return context.Canceled }
	failed, err := Capture(cancelled, s, d, old, "plan")
	if !errors.Is(err, context.Canceled) || failed.Status != "incomplete" {
		t.Fatal(err)
	}
	var state string
	if err = s.DB.QueryRow("SELECT status FROM zone_snapshots WHERE id=?", failed.ID).Scan(&state); err != nil || state != "incomplete" {
		t.Fatal(state, err)
	}
	got, err := Latest(ctx, s, d.ID)
	if err != nil || got.ID != latest.ID {
		t.Fatal(got.ID, err)
	}
	if _, err = s.DB.Exec("UPDATE zone_snapshot_payloads SET size_bytes=?", BudgetBytes); err != nil {
		t.Fatal(err)
	}
	if _, err = Save(ctx, s, d, dnsfixture.Records(5), "manual"); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec("UPDATE domains SET provider_domain_id='rebound' WHERE id=?", d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(ctx, s, d.ID, latest.ID); !errors.Is(err, ErrIncomplete) {
		t.Fatal("rebound domain accepted", err)
	}
	if _, err = Save(ctx, s, d, nil, "manual"); err == nil {
		t.Fatal("stale binding accepted")
	}
}

func TestZonePlanRejectsTampering(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	d := addDomain(t, s, "dnspod")
	z, err := Save(ctx, s, d, dnsfixture.Records(300), "manual")
	if err != nil {
		t.Fatal(err)
	}
	key := s.Box
	s.Box, err = cryptobox.New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if snap, err := Load(ctx, s, d.ID, z.ID); !errors.Is(err, store.ErrMasterKeyMismatch) || len(snap.Records) != 0 {
		t.Fatal(err)
	}
	s.Box = key
	if _, err = s.DB.Exec("UPDATE zone_snapshot_chunks SET data_ciphertext=(SELECT data_ciphertext FROM zone_snapshot_chunks WHERE chunk_no=1) WHERE chunk_no=0"); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(ctx, s, d.ID, z.ID); !errors.Is(err, store.ErrMasterKeyMismatch) {
		t.Fatal("AAD swap accepted", err)
	}
	if _, err = s.DB.Exec("DELETE FROM zone_snapshot_chunks WHERE chunk_no=0"); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(ctx, s, d.ID, z.ID); !errors.Is(err, ErrIncomplete) {
		t.Fatal("missing chunk accepted", err)
	}
}

func TestZonePlanUpgradeAndArchive(t *testing.T) {
	ctx := t.Context()
	box, err := cryptobox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(ctx, "sqlite:"+filepath.Join(t.TempDir(), "v7.db"), box)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	files, err := migrations.FilesFor("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, s.DB.Raw(), files)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = provider.UpTo(ctx, 7); err != nil {
		t.Fatal(err)
	}
	d := addDomain(t, s, "cloudflare")
	if err = s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	txt := row("_example", "TXT", " sensitive-test-content ")
	txt.ID = "1"
	snap, err := Save(ctx, s, d, []dns.Record{txt}, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if err = Reference(ctx, s, snap.ID, "baseline", "test"); err != nil {
		t.Fatal(err)
	}
	archive, report, err := backup.Capture(ctx, s, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"zone_snapshots", "zone_snapshot_payloads", "zone_snapshot_chunks", "zone_snapshot_refs"} {
		if report.Counts[name] != 1 {
			t.Fatal("missing table", name)
		}
	}
	path := filepath.Join(t.TempDir(), "backup.enc")
	if err = backup.Write(path, s.Box, archive); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(b), txt.Value) {
		t.Fatal("archive leaked TXT", err)
	}
	archive, err = backup.Read(path, s.Box)
	if err != nil {
		t.Fatal(err)
	}
	target := newStore(t)
	if _, err = backup.Restore(ctx, target, archive, true, true); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(ctx, target, d.ID, snap.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("dry run left business data", err)
	}
	if _, err = backup.Restore(ctx, target, archive, true, false); err != nil {
		t.Fatal(err)
	}
	restored, err := Load(ctx, target, d.ID, snap.ID)
	if err != nil || !reflect.DeepEqual(restored.Records, snap.Records) {
		t.Fatal(err)
	}
}

func TestZonePlanRejectsStaleLease(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	d := addDomain(t, s, "dnspod")
	p := dnsfixture.New(d.Provider, dnsfixture.Records(2))
	snap, err := CaptureChecked(ctx, s, d, p, "manual", func(context.Context) error {
		if p.Counts().Reads != 2 {
			t.Fatal("lease checked before collection")
		}
		return store.ErrLeaseLost
	})
	if !errors.Is(err, store.ErrLeaseLost) || snap.Status != "incomplete" || snap.Records != nil {
		t.Fatal(snap.Status, err)
	}
	if _, err := Latest(ctx, s, d.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	if n, err := Usage(ctx, s); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

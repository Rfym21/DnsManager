package backup

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestRestoreMasterKeyBinding(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	open := func(t *testing.T, filename string, bind bool) *store.Store {
		t.Helper()
		s, err := store.OpenWithKeyFile(ctx, "sqlite:"+filename, store.OpenOptions{
			MasterKeyFile: filepath.Join(dir, "master.key"), Migrate: true, StartService: bind,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	for _, tc := range []struct {
		name                     string
		boundSource, boundTarget bool
	}{
		{"legacy-to-bound", false, true},
		{"bound-to-empty", true, false},
		{"bound-to-bound", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := open(t, filepath.Join(dir, tc.name+"-source.sqlite"), tc.boundSource)
			if err := source.SaveSetting(ctx, "sample", "archive-value"); err != nil {
				t.Fatal(err)
			}
			snapshot, _, err := Capture(ctx, source, true)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, tc.name+"-target.sqlite")
			target := open(t, path, tc.boundTarget)
			binding := func() string {
				t.Helper()
				var ciphertext string
				if err := target.DB.QueryRow("SELECT COALESCE(MAX(ciphertext),'') FROM settings WHERE name=?", store.MasterKeySetting).Scan(&ciphertext); err != nil {
					t.Fatal(err)
				}
				return ciphertext
			}
			before := binding()
			if (before != "") != tc.boundTarget {
				t.Fatal("incorrect initial binding")
			}
			preview, err := Restore(ctx, target, snapshot, true, true)
			if err != nil || !preview.DryRun || preview.Restored || binding() != before {
				t.Fatalf("preview changed target binding: %v", err)
			}
			report, err := Restore(ctx, target, snapshot, true, false)
			if err != nil || !report.Restored || (binding() != "") != tc.boundSource {
				t.Fatalf("restore failed to reproduce archived settings: %v", err)
			}
			service := open(t, path, true)
			var got string
			if err := service.Setting(ctx, "sample", &got); err != nil || got != "archive-value" || binding() == "" {
				t.Fatalf("restored database failed service startup: %v", err)
			}
			before = binding()
			if _, err := Restore(ctx, target, snapshot, true, false); err == nil || binding() != before {
				t.Fatal("non-empty restore replaced application data or key binding")
			}
			if _, err := target.DB.Exec("UPDATE settings SET ciphertext='invalid' WHERE name='sample'"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Capture(ctx, target, true); !errors.Is(err, store.ErrMasterKeyMismatch) {
				t.Fatalf("capture trusted binding without verifying stored fields: %v", err)
			}
		})
	}
}

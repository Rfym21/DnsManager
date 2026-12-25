package store

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
)

// Fail if a migration adds data that would be omitted from archive capture or
// the startup master key inventory. Inspect the migrated schema, not SQL text.
func TestApplicationTableRegistry(t *testing.T) {
	ctx := context.Background()
	box, err := cryptobox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, "sqlite:"+filepath.Join(t.TempDir(), "registry.sqlite"), box)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT m.name, p.name FROM sqlite_master m JOIN pragma_table_info(m.name) p WHERE m.type='table' AND m.name NOT LIKE 'sqlite_%'")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols := map[string][]string{}
	for rows.Next() {
		var table, field string
		if err = rows.Scan(&table, &field); err != nil {
			t.Fatal(err)
		}
		cols[table] = append(cols[table], field)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	tables := ApplicationTables()
	for table, fields := range cols {
		if !slices.Contains(tables, table) {
			t.Errorf("table %q missing from application inventory", table)
		}
		for _, field := range fields {
			if (strings.HasSuffix(field, "_ciphertext") || field == "ciphertext" || field == "totp_secret") && encryptedTables[table].fields[field] == "" {
				t.Errorf("unregistered encryption context for %s.%s", table, field)
			}
		}
	}
	for _, table := range tables {
		if len(cols[table]) == 0 {
			t.Errorf("nonexistent table %q", table)
		}
	}
	for table, spec := range encryptedTables {
		for _, field := range spec.ids {
			if !slices.Contains(cols[table], field) {
				t.Errorf("nonexistent key %s.%s", table, field)
			}
		}
		for field := range spec.fields {
			if !slices.Contains(cols[table], field) {
				t.Errorf("nonexistent encrypted field %s.%s", table, field)
			}
		}
	}
}

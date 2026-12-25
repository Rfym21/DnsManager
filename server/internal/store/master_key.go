package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/database"
)

// MasterKeySetting binds a service database to its key, even before user setup.
const MasterKeySetting = "internal:master_key"

// ApplicationTables lists all tables covered by initialization and backup,
// including historical compatibility tables.
func ApplicationTables() []string {
	return appendFeatureTables([]string{
		"users", "domain_grants", "sessions", "api_tokens", "provider_accounts", "domains",
		"objects", "jobs", "job_events", "audit_events", "settings", "login_attempts",
		"owner_registry", "migration_imports", "job_items", "worker_heartbeats",
		"notification_outbox", "login_tickets", "object_schedule_state", "legacy_identities",
		"legacy_resources", "migration_manifests", "legacy_id_map", "legacy_api_credentials",
		"migration_archives", "business_events", "dns_challenge_intents", "goose_db_version",
	})
}

// Keep the scopes in one place for first startup, archive capture and restore.
// Each scope consists of a prefix followed by the row's identifying columns.
type encryptedTable struct {
	ids    []string
	fields map[string]string
}

var encryptedTables = map[string]encryptedTable{
	"users":                  {[]string{"id"}, map[string]string{"totp_secret": "totp"}},
	"provider_accounts":      {[]string{"id"}, map[string]string{"config_ciphertext": "account"}},
	"objects":                {[]string{"id"}, map[string]string{"data_ciphertext": "object"}},
	"settings":               {[]string{"name"}, map[string]string{"ciphertext": "setting"}},
	"jobs":                   {[]string{"id"}, map[string]string{"payload_ciphertext": "job-payload", "checkpoint_ciphertext": "job-checkpoint", "result_ciphertext": "job-result", "context_ciphertext": "job-context"}},
	"job_items":              {[]string{"job_id", "item_index"}, map[string]string{"detail_ciphertext": "job-item"}},
	"notification_outbox":    {[]string{"id"}, map[string]string{"payload_ciphertext": "notification"}},
	"business_events":        {[]string{"id"}, map[string]string{"payload_ciphertext": "business-event"}},
	"legacy_identities":      {[]string{"user_id"}, map[string]string{"api_key_ciphertext": "legacy-api"}},
	"legacy_api_credentials": {[]string{"user_id"}, map[string]string{"key_ciphertext": "legacy-api"}},
	"migration_manifests":    {[]string{"id"}, map[string]string{"archive_ciphertext": "migration-manifest"}},
	"migration_archives":     {[]string{"manifest_id", "source_table", "source_id"}, map[string]string{"data_ciphertext": "migration-archive"}},
	"dns_challenge_intents":  {[]string{"job_id", "challenge_key"}, map[string]string{"intent_ciphertext": "dns-intent"}},
}

// ErrMasterKeyMismatch signals that stored ciphertext cannot be authenticated.
var ErrMasterKeyMismatch = errors.New("database encrypted fields do not match the supplied master key or are damaged")

// VerifyEncryptedRow checks all encrypted fields in a database or archive row.
func VerifyEncryptedRow(box *cryptobox.Box, table string, value func(string) string) error {
	spec := encryptedTables[table]
	for field, prefix := range spec.fields {
		ciphertext := value(field)
		marker := table == "settings" && value("name") == MasterKeySetting
		if ciphertext == "" {
			switch field {
			case "totp_secret", "checkpoint_ciphertext", "result_ciphertext", "context_ciphertext", "detail_ciphertext", "api_key_ciphertext":
				continue // Nullable or not present in an older schema.
			}
			return ErrMasterKeyMismatch
		}
		scope := prefix
		for _, id := range spec.ids {
			scope += ":" + value(id)
		}
		plain, err := box.Open(scope, ciphertext)
		if err != nil || marker && string(plain) != "true" {
			return ErrMasterKeyMismatch
		}
	}
	return nil
}

// Keep first startup, migration and key binding under the same lock. A second
// replica with a different state directory must see the winner's binding.
func (s *Store) initialize(ctx context.Context, opts OpenOptions) error {
	release, err := s.LockSchema(ctx, 30*time.Second)
	if err != nil {
		return err
	}
	defer release()
	columns, err := s.applicationColumns(ctx)
	if err != nil {
		return fmt.Errorf("inspect database before key verification: %w", err)
	}
	if s.Box == nil {
		s.Box, err = s.loadMasterKey(ctx, opts, columns)
		if err != nil {
			return err
		}
	}
	bound := false
	if columns["settings"] != nil {
		bound, err = s.CheckMasterKeyBinding(ctx, s.DB)
		if err != nil {
			return err
		}
	}
	if !bound {
		for table := range encryptedTables {
			if columns[table] == nil {
				continue
			}
			if err = s.verifyTable(ctx, table, columns[table]); err != nil {
				return fmt.Errorf("verify encrypted data in %s: %w", table, err)
			}
		}
	}
	if opts.Migrate {
		if err = s.migrate(ctx); err != nil {
			return fmt.Errorf("database migration: %w", err)
		}
	}
	if opts.StartService && !bound {
		ciphertext, err := s.Encrypt("setting:"+MasterKeySetting, true)
		if err != nil {
			return err
		}
		// Never upsert a key binding. Maintenance commands leave the database
		// alone so that a migrated target remains empty for restore.
		_, err = s.DB.ExecContext(ctx, "INSERT INTO settings(name,ciphertext,updated_at) VALUES(?,?,UTC_TIMESTAMP(6))", MasterKeySetting, ciphertext)
		if err != nil {
			return fmt.Errorf("bind database master key: %w", err)
		}
	}
	return nil
}

func (s *Store) loadMasterKey(ctx context.Context, opts OpenOptions, columns map[string]map[string]bool) (*cryptobox.Box, error) {
	box, err := cryptobox.Load(opts.MasterKeyFile)
	if !errors.Is(err, os.ErrNotExist) || !opts.Migrate {
		return box, err
	}
	// Even a database with only a user and no ciphertext is an existing
	// installation. Never replace a lost volume automatically.
	for _, table := range ApplicationTables() {
		if columns[table] == nil || table == "goose_db_version" {
			continue
		}
		var one int
		err = s.DB.QueryRowContext(ctx, "SELECT 1 FROM "+table+" LIMIT 1").Scan(&one)
		if err == nil {
			return nil, errors.New("existing database requires the original MASTER_KEY_FILE")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("check for existing application data: %w", err)
		}
	}
	return cryptobox.LoadOrCreate(opts.MasterKeyFile)
}

type keyReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// CheckMasterKeyBinding authenticates a binding in the current connection or
// restore transaction. Only an absent binding allows legacy verification.
func (s *Store) CheckMasterKeyBinding(ctx context.Context, q keyReader) (bool, error) {
	var ciphertext string
	err := q.QueryRowContext(ctx, "SELECT ciphertext FROM settings WHERE name=?", MasterKeySetting).Scan(&ciphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read database master key binding: %w", err)
	}
	plain, err := s.Box.Open("setting:"+MasterKeySetting, ciphertext)
	if err != nil || string(plain) != "true" {
		return false, ErrMasterKeyMismatch
	}
	return true, nil
}

// Older installations may not have all encrypted tables and job columns yet.
func (s *Store) applicationColumns(ctx context.Context) (map[string]map[string]bool, error) {
	query := "SELECT TABLE_NAME,COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()"
	switch s.Dialect() {
	case database.PostgreSQL:
		query = "SELECT table_name,column_name FROM information_schema.columns WHERE table_schema=current_schema()"
	case database.SQLite:
		query = "SELECT m.name,c.name FROM sqlite_master m JOIN pragma_table_info(m.name) c WHERE m.type='table' AND m.name NOT GLOB 'sqlite_*'"
	}
	rows, err := s.DB.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns := map[string]map[string]bool{}
	for rows.Next() {
		var table, column string
		if err = rows.Scan(&table, &column); err != nil {
			return nil, err
		}
		if columns[table] == nil {
			columns[table] = map[string]bool{}
		}
		columns[table][column] = true
	}
	return columns, rows.Err()
}

func (s *Store) verifyTable(ctx context.Context, table string, columns map[string]bool) error {
	spec := encryptedTables[table]
	fields := append([]string(nil), spec.ids...)
	for name := range spec.fields {
		if columns[name] {
			fields = append(fields, name)
		}
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT "+strings.Join(fields, ",")+" FROM "+table)
	if err != nil {
		return err
	}
	defer rows.Close()
	values := map[string]*sql.NullString{}
	args := make([]any, len(fields))
	for i, field := range fields {
		values[field] = &sql.NullString{}
		args[i] = values[field]
	}
	value := func(name string) string {
		if field := values[name]; field != nil {
			return field.String
		}
		return ""
	}
	for rows.Next() {
		if err = rows.Scan(args...); err != nil {
			return err
		}
		if err = VerifyEncryptedRow(s.Box, table, value); err != nil {
			return err
		}
	}
	return rows.Err()
}

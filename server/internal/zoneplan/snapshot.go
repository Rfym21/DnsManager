package zoneplan

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

// Snapshot describes one immutable capture. Do not serialize the raw records
// with the history metadata or a worker result.
type Snapshot struct {
	ID          string       `json:"id"`
	DomainID    string       `json:"domain_id"`
	AccountID   string       `json:"account_id"`
	Provider    string       `json:"provider"`
	Zone        string       `json:"zone"`
	Source      string       `json:"source"`
	Status      string       `json:"status"`
	Generation  int64        `json:"generation"`
	PageCount   int          `json:"page_count"`
	RecordCount int          `json:"record_count"`
	SizeBytes   int64        `json:"size_bytes"`
	CreatedAt   time.Time    `json:"created_at"`
	CompletedAt *time.Time   `json:"completed_at"`
	Records     []dns.Record `json:"-"`
}

// ErrCapacity indicates that retaining a new payload exceeds the budget.
var ErrCapacity = errors.New("DNS 快照容量不足，请检查保留策略与备份空间")

// BudgetBytes reserves half of the backup plaintext ceiling for other tables.
const BudgetBytes int64 = 384 << 20

var sourceName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// The manifest binds the head to the account, remote zone and shared payload.
// Its digest is encrypted to avoid leaking a fingerprint of sensitive TXT data.
type manifest struct {
	Domain, Account, Remote, Provider, Zone, Source, Payload string
	Generation                                               int64
	Count, Pages, Chunks                                     int
	Digest                                                   [32]byte
}

func (snap Snapshot) binding(remote string) manifest {
	return manifest{Domain: snap.DomainID, Account: snap.AccountID, Remote: remote, Provider: snap.Provider, Zone: snap.Zone, Source: snap.Source, Generation: snap.Generation, Count: snap.RecordCount, Pages: snap.PageCount}
}

// Capture reserves a generation before contacting the provider. Only a fully
// verified scan can transition to complete and be consumed by Latest or Load.
func Capture(ctx context.Context, s *store.Store, d store.Domain, p dns.Provider, source string) (Snapshot, error) {
	return CaptureChecked(ctx, s, d, p, source, nil)
}

// CaptureChecked reruns the caller's lease, cancellation and access checks
// just before publication. The caller must also authorize the initial read.
func CaptureChecked(ctx context.Context, s *store.Store, d store.Domain, p dns.Provider, source string, check func(context.Context) error) (Snapshot, error) {
	if source == "cluster" {
		return Snapshot{}, errInvalid
	}
	return capture(ctx, s, d, source, check, func(snap *Snapshot) error { return collect(ctx, d, p, snap) })
}

// Save stores an already assembled set. A cluster candidate must have source
// "cluster" so it cannot be mistaken for a provider observation.
func Save(ctx context.Context, s *store.Store, d store.Domain, records []dns.Record, source string) (Snapshot, error) {
	return capture(ctx, s, d, source, nil, func(snap *Snapshot) error {
		if len(records) > maxRecords {
			return ErrCapacity
		}
		for _, r := range records {
			if _, err := identify(r, snap.Zone, d.Provider); err != nil {
				return err
			}
		}
		snap.RecordCount = len(records)
		snap.Records = slices.Clone(records)
		return nil
	})
}

func capture(ctx context.Context, s *store.Store, d store.Domain, source string, check func(context.Context) error, read func(*Snapshot) error) (snap Snapshot, err error) {
	snap, err = begin(ctx, s, d, source)
	if err != nil {
		return Snapshot{}, err
	}
	defer func() {
		if err == nil {
			return
		}
		snap.Status = "incomplete"
		snap.Records = nil
		snap.SizeBytes = 0
		now := time.Now().UTC()
		snap.CompletedAt = &now
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_, e := s.DB.ExecContext(cleanup, "UPDATE zone_snapshots SET status='incomplete',page_count=?,record_count=?,completed_at=? WHERE id=? AND status='collecting'", snap.PageCount, snap.RecordCount, now, snap.ID)
		if e != nil {
			err = errors.Join(err, fmt.Errorf("mark incomplete snapshot: %w", e))
		}
	}()
	if err = read(&snap); err != nil {
		return snap, err
	}
	err = publish(ctx, s, d, &snap, check)
	return snap, err
}

func begin(ctx context.Context, s *store.Store, d store.Domain, source string) (Snapshot, error) {
	zone, err := dns.CanonicalName(d.ASCIIName)
	if err != nil || !sourceName.MatchString(source) || d.Provider == "" {
		return Snapshot{}, errInvalid
	}
	id, err := store.ID()
	if err != nil {
		return Snapshot{}, err
	}
	snap := Snapshot{ID: id, DomainID: d.ID, AccountID: d.AccountID, Provider: d.Provider, Zone: zone, Source: source, Status: "collecting", CreatedAt: time.Now().UTC()}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Snapshot{}, err
	}
	defer tx.Rollback()
	var bound string
	err = tx.QueryRowContext(ctx, `SELECT d.id FROM domains d JOIN provider_accounts a ON d.account_id=a.id WHERE d.id=? AND d.account_id=? AND d.provider_domain_id=? AND d.ascii_name=? AND a.provider=? FOR UPDATE`, d.ID, d.AccountID, d.ProviderDomainID, zone, d.Provider).Scan(&bound)
	if err != nil {
		return Snapshot{}, fmt.Errorf("validate snapshot binding: %w", err)
	}
	err = tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(generation),0)+1 FROM zone_snapshots WHERE domain_id=?", d.ID).Scan(&snap.Generation)
	if err != nil {
		return Snapshot{}, err
	}
	marker, err := s.Encrypt("zone-manifest:"+id, snap.binding(d.ProviderDomainID))
	if err != nil {
		return Snapshot{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO zone_snapshots (id,domain_id,account_id,provider,zone,source,status,generation,manifest_ciphertext,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)`, id, d.ID, d.AccountID, d.Provider, zone, source, snap.Status, snap.Generation, marker, snap.CreatedAt)
	if err != nil {
		return Snapshot{}, fmt.Errorf("reserve snapshot generation: %w", err)
	}
	return snap, tx.Commit()
}

func publish(ctx context.Context, s *store.Store, d store.Domain, snap *Snapshot, check func(context.Context) error) error {
	m := snap.binding(d.ProviderDomainID)
	digest, err := orderAndDigest(snap.Records)
	if err != nil {
		return err
	}
	m.Digest = digest
	if snap.Source != "cluster" {
		last, old, err := header(ctx, s, d.ID, "")
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			if last.Generation > snap.Generation || snap.RecordCount == 0 && last.RecordCount != 0 {
				return ErrIncomplete
			}
			if old.Digest == m.Digest {
				if err := readChunks(ctx, s, &last, old); err != nil {
					return err
				}
				m.Payload = old.Payload
				m.Chunks = old.Chunks
			}
		}
	}
	var chunks []string
	if m.Payload == "" {
		m.Payload = snap.ID
		chunks, snap.SizeBytes, err = sealChunks(ctx, s, m.Payload, snap.Records)
		if err != nil {
			return err
		}
		m.Chunks = len(chunks)
	}
	marker, err := s.Encrypt("zone-manifest:"+snap.ID, m)
	if err != nil {
		return err
	}
	// Serialize only the budget and publication transaction, never network I/O.
	pool := s.LockDB
	if pool == nil {
		pool = s.DB
	}
	release, err := pool.Lock(ctx, []string{"zone-snapshot-budget"}, 10*time.Second)
	if err != nil {
		return err
	}
	defer release()
	used, err := Usage(ctx, s)
	if err != nil {
		return err
	}
	if used+snap.SizeBytes > BudgetBytes {
		return ErrCapacity
	}
	if check != nil {
		if err := check(ctx); err != nil {
			return err
		}
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var latest int64
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(generation),0) FROM zone_snapshots WHERE domain_id=? AND source<>'cluster' AND status='complete'`, d.ID).Scan(&latest)
	if err != nil {
		return err
	}
	if snap.Source != "cluster" && latest > snap.Generation {
		return ErrIncomplete
	}
	if len(chunks) > 0 {
		_, err = tx.ExecContext(ctx, "INSERT INTO zone_snapshot_payloads (id,domain_id,account_id,size_bytes,chunk_count) VALUES (?,?,?,?,?)", m.Payload, d.ID, d.AccountID, snap.SizeBytes, m.Chunks)
		if err != nil {
			return err
		}
		for i, enc := range chunks {
			_, err = tx.ExecContext(ctx, "INSERT INTO zone_snapshot_chunks (snapshot_id,chunk_no,data_ciphertext) VALUES (?,?,?)", m.Payload, i, enc)
			if err != nil {
				return err
			}
		}
	}
	now := time.Now().UTC()
	result, err := tx.ExecContext(ctx, `UPDATE zone_snapshots SET status='complete',payload_id=?,page_count=?,record_count=?,size_bytes=?,manifest_ciphertext=?,completed_at=? WHERE id=? AND status='collecting' AND EXISTS (SELECT 1 FROM domains d JOIN provider_accounts a ON d.account_id=a.id WHERE d.id=? AND d.account_id=? AND d.provider_domain_id=? AND d.ascii_name=? AND a.provider=?)`, m.Payload, snap.PageCount, snap.RecordCount, snap.SizeBytes, marker, now, snap.ID, d.ID, d.AccountID, d.ProviderDomainID, snap.Zone, d.Provider)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrIncomplete
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	snap.Status = "complete"
	snap.CompletedAt = &now
	return nil
}

// Load checks the authenticated metadata against the current account and
// remote zone before decrypting any records. An empty ID is never a wildcard.
func Load(ctx context.Context, s *store.Store, domainID, id string) (Snapshot, error) {
	if id == "" {
		return Snapshot{}, sql.ErrNoRows
	}
	return load(ctx, s, domainID, id)
}

// Latest returns the highest complete real observation for the current zone.
func Latest(ctx context.Context, s *store.Store, domainID string) (Snapshot, error) {
	return load(ctx, s, domainID, "")
}

func load(ctx context.Context, s *store.Store, domainID, id string) (Snapshot, error) {
	snap, m, err := header(ctx, s, domainID, id)
	if err != nil {
		return Snapshot{}, err
	}
	if err := readChunks(ctx, s, &snap, m); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}

func header(ctx context.Context, s *store.Store, domainID, id string) (Snapshot, manifest, error) {
	query := `SELECT z.id,z.domain_id,z.account_id,z.provider,z.zone,z.source,z.status,z.generation,z.page_count,z.record_count,z.size_bytes,z.created_at,z.completed_at,z.payload_id,z.manifest_ciphertext,d.provider_domain_id,p.chunk_count
 FROM zone_snapshots z JOIN domains d ON d.id=z.domain_id AND d.account_id=z.account_id AND d.ascii_name=z.zone
 JOIN provider_accounts a ON a.id=d.account_id AND a.provider=z.provider
 JOIN zone_snapshot_payloads p ON p.id=z.payload_id AND p.domain_id=z.domain_id AND p.account_id=z.account_id
 WHERE z.domain_id=? AND z.status='complete'`
	args := []any{domainID}
	if id != "" {
		query += " AND z.id=?"
		args = append(args, id)
	} else {
		query += " AND z.source<>'cluster' ORDER BY z.generation DESC LIMIT 1"
	}
	var z Snapshot
	var m manifest
	var payload, marker, remote string
	var chunks int
	err := s.DB.QueryRowContext(ctx, query, args...).Scan(&z.ID, &z.DomainID, &z.AccountID, &z.Provider, &z.Zone, &z.Source, &z.Status, &z.Generation, &z.PageCount, &z.RecordCount, &z.SizeBytes, &z.CreatedAt, &z.CompletedAt, &payload, &marker, &remote, &chunks)
	if err != nil {
		return Snapshot{}, manifest{}, err
	}
	if err := s.Decrypt("zone-manifest:"+z.ID, marker, &m); err != nil {
		return Snapshot{}, manifest{}, store.ErrMasterKeyMismatch
	}
	// A re-bound domain may start a fresh history, never a deduplicated
	// version of the old remote zone.
	if m.Remote != remote && id == "" {
		return Snapshot{}, manifest{}, sql.ErrNoRows
	}
	expected := z.binding(remote)
	expected.Payload = payload
	expected.Chunks = chunks
	expected.Digest = m.Digest
	if expected != m || z.CompletedAt == nil || chunks < 1 || z.RecordCount < 0 || z.RecordCount > maxRecords {
		return Snapshot{}, manifest{}, ErrIncomplete
	}
	return z, m, nil
}

// Usage counts unique encrypted payloads, including orphans until Prune runs.
func Usage(ctx context.Context, s *store.Store) (int64, error) {
	var size int64
	err := s.DB.QueryRowContext(ctx, "SELECT COALESCE(SUM(size_bytes),0) FROM zone_snapshot_payloads").Scan(&size)
	return size, err
}

// Prune deletes only payloads with no surviving versions. The foreign key
// prevents concurrent snapshot creation from acquiring a dangling payload.
func Prune(ctx context.Context, s *store.Store) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM zone_snapshot_payloads WHERE NOT EXISTS (SELECT 1 FROM zone_snapshots WHERE payload_id=zone_snapshot_payloads.id)`)
	return err
}

// Reference idempotently protects a complete version from retention cleanup.
func Reference(ctx context.Context, s *store.Store, snapshotID, refType, refID string) error {
	if !sourceName.MatchString(refType) || len(refID) < 1 || len(refID) > 64 {
		return errInvalid
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id string
	if err := tx.QueryRowContext(ctx, "SELECT id FROM zone_snapshots WHERE id=? AND status='complete' FOR UPDATE", snapshotID).Scan(&id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT IGNORE INTO zone_snapshot_refs(snapshot_id,ref_type,ref_id) VALUES (?,?,?)", snapshotID, refType, refID); err != nil {
		return err
	}
	return tx.Commit()
}

// Release removes just this consumer's reference to a snapshot.
func Release(ctx context.Context, s *store.Store, snapshotID, refType, refID string) error {
	_, err := s.DB.ExecContext(ctx, "DELETE FROM zone_snapshot_refs WHERE snapshot_id=? AND ref_type=? AND ref_id=?", snapshotID, refType, refID)
	return err
}

package cluster

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/database"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

// Interval bounds both the full-list cycle and a scan's eligibility for planning.
const Interval = 15 * time.Minute

type config struct {
	Name, Endpoint, Namespace, Suffix, Zone, AccountID, RemoteID string
	LastSyncAt, LastSyncPlanID                                   string
	Credentials                                                  Credentials
}

func encryptConfig(s *store.Store, p Policy) (string, error) {
	return s.Encrypt("cluster-config:"+p.ID, config{
		Name: p.Name, Endpoint: p.Endpoint, Namespace: p.Namespace, Suffix: p.Suffix, Zone: p.Zone,
		AccountID: p.AccountID, RemoteID: p.RemoteID, Credentials: p.Credentials,
		LastSyncAt: p.LastSyncAt, LastSyncPlanID: p.LastSyncPlanID,
	})
}

// Create stores a new configuration with no polling or DNS permissions enabled.
func Create(ctx context.Context, s *store.Store, p Policy) (Policy, error) {
	d, err := s.Domain(ctx, p.DomainID)
	if err != nil {
		return Policy{}, err
	}
	p.Name = strings.TrimSpace(p.Name)
	p.Endpoint = strings.TrimSuffix(strings.TrimSpace(p.Endpoint), "/")
	p.Zone, p.AccountID, p.RemoteID = d.ASCIIName, d.AccountID, d.ProviderDomainID
	p.Suffix, err = dns.CanonicalName(p.Suffix)
	if err != nil || !within(p.Suffix, p.Zone) || p.Name == "" || len(p.Name) > 128 || strings.ContainsAny(p.Name, "\r\n") {
		return Policy{}, ErrInvalid
	}
	if _, err = client(p); err != nil {
		return Policy{}, err
	}
	p.ID, err = store.ID()
	if err != nil {
		return Policy{}, err
	}
	cfg, err := encryptConfig(s, p)
	if err != nil {
		return Policy{}, err
	}
	report, err := s.Encrypt("cluster-report:"+p.ID, []Entry{})
	if err != nil {
		return Policy{}, err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO cluster_sync_policies(id,domain_id,owner_id,mode,revision,config_ciphertext,report_ciphertext) VALUES (?,?,?,'preview',1,?,?)`, p.ID, p.DomainID, p.OwnerID, cfg, report)
	if err != nil {
		return Policy{}, err
	}
	return Get(ctx, s, p.ID)
}

const policyColumns = `SELECT p.id,p.domain_id,p.owner_id,p.mode,p.revision,p.config_ciphertext,p.last_scan_at,p.next_run_at,p.last_error,p.scan_id,p.snapshot_id,p.plan_id,p.job_id,COALESCE(j.state,'') FROM cluster_sync_policies p LEFT JOIN jobs j ON p.job_id=j.id`

func scanPolicy(s *store.Store, row interface{ Scan(...any) error }) (Policy, error) {
	var p Policy
	var enc string
	var c config
	var last, next sql.NullTime
	if err := row.Scan(&p.ID, &p.DomainID, &p.OwnerID, &p.Mode, &p.Version, &enc, &last, &next, &p.LastError, &p.ScanID, &p.SnapshotID, &p.PlanID, &p.JobID, &p.JobState); err != nil {
		return p, err
	}
	if last.Valid {
		p.LastScanAt = last.Time.UTC().Format(time.RFC3339Nano)
	}
	if next.Valid {
		p.NextRunAt = next.Time.UTC().Format(time.RFC3339Nano)
	}
	if err := s.Decrypt("cluster-config:"+p.ID, enc, &c); err != nil {
		return Policy{}, err
	}
	p.Name, p.Endpoint, p.Namespace, p.Suffix, p.Zone = c.Name, c.Endpoint, c.Namespace, c.Suffix, c.Zone
	p.AccountID, p.RemoteID, p.Credentials = c.AccountID, c.RemoteID, c.Credentials
	p.LastSyncAt, p.LastSyncPlanID = c.LastSyncAt, c.LastSyncPlanID
	return p, nil
}

// Get resolves a policy including its encrypted internal fields.
func Get(ctx context.Context, s *store.Store, id string) (Policy, error) {
	return scanPolicy(s, s.DB.QueryRowContext(ctx, policyColumns+" WHERE p.id=?", id))
}

// HoldsPlan locks the policy while retention checks both the active scan and
// the last confirmed receipt, which survives a new scan or a policy pause.
func HoldsPlan(ctx context.Context, s *store.Store, tx *database.Tx, id, planID string) (bool, error) {
	var active, enc string
	err := tx.QueryRowContext(ctx, "SELECT plan_id,config_ciphertext FROM cluster_sync_policies WHERE id=? FOR UPDATE", id).Scan(&active, &enc)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var c config
	if err = s.Decrypt("cluster-config:"+id, enc, &c); err != nil {
		return false, err
	}
	return active == planID || c.LastSyncPlanID == planID, nil
}

// List returns policies or a bounded batch due for scheduled full scans.
func List(ctx context.Context, s *store.Store, dueOnly bool) ([]Policy, error) {
	query := policyColumns + " ORDER BY p.id"
	if dueOnly {
		query = policyColumns + " WHERE p.mode IN ('watch','enabled') AND p.next_run_at<=UTC_TIMESTAMP(6) ORDER BY p.next_run_at LIMIT 20"
	}
	rows, err := s.DB.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Policy{}
	for rows.Next() {
		p, e := scanPolicy(s, rows)
		if e != nil {
			return nil, e
		}
		items = append(items, p)
	}
	return items, rows.Err()
}

// Report requires the same revision and scan to avoid stale policy views.
func Report(ctx context.Context, s *store.Store, p Policy) ([]Entry, error) {
	entries := []Entry{}
	if p.ScanID == "" {
		return entries, nil
	}
	var enc string
	if err := s.DB.QueryRowContext(ctx, "SELECT report_ciphertext FROM cluster_sync_policies WHERE id=? AND revision=? AND scan_id=?", p.ID, p.Version, p.ScanID).Scan(&enc); err != nil {
		return nil, err
	}
	if err := s.Decrypt("cluster-report:"+p.ID, enc, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// Active determines whether a fresh scan may be taken.
func (p Policy) Active() bool { return p.Mode == "preview" || p.Scheduled() }

// Scheduled determines whether the polling cycle was explicitly enabled.
func (p Policy) Scheduled() bool { return p.Mode == "watch" || p.Mode == "enabled" }

// Fresh validates the short-lived scan, independently of the DNS plan's expiry.
func (p Policy) Fresh() bool {
	at, e := time.Parse(time.RFC3339Nano, p.LastScanAt)
	age := time.Since(at)
	return p.ScanID != "" && p.LastError == "" && e == nil && age < Interval && age >= 0
}

// Bound verifies the original principal and immutable hosted-zone binding.
func (p Policy) Bound(ctx context.Context, s *store.Store) (store.Domain, error) {
	u, err := s.User(ctx, p.OwnerID)
	if err != nil || !u.Enabled || u.Role != "admin" {
		return store.Domain{}, store.ErrForbidden
	}
	d, err := s.Domain(ctx, p.DomainID)
	if err != nil {
		return d, err
	}
	if d.AccountID != p.AccountID || d.ProviderDomainID != p.RemoteID || d.ASCIIName != p.Zone {
		return d, store.ErrConflict
	}
	return d, nil
}

// Configure requires the policy resource lock. Every mode or credential change
// invalidates queued scans and DNS plans, including pause followed by resume.
func Configure(ctx context.Context, s *store.Store, p Policy, mode string, rotate *Credentials) (Policy, error) {
	if p.Mode == "retired" {
		return Policy{}, store.ErrConflict
	}
	var next any
	if rotate != nil {
		mode = "preview"
		if rotate.CAPEM == "" {
			rotate.CAPEM = p.Credentials.CAPEM
		}
		p.Credentials = *rotate
		if _, err := client(p); err != nil {
			return Policy{}, err
		}
	}
	switch mode {
	case "preview", "paused":
	case "retired":
		p.Credentials = Credentials{}
	case "enabled", "watch":
		if _, err := p.Bound(ctx, s); err != nil {
			return Policy{}, err
		}
		if mode == "enabled" && !p.Fresh() {
			return Policy{}, store.ErrConflict
		}
		next = time.Now().UTC()
	default:
		return Policy{}, ErrInvalid
	}
	cfg, err := encryptConfig(s, p)
	if err != nil {
		return Policy{}, err
	}
	empty, err := s.Encrypt("cluster-report:"+p.ID, []Entry{})
	if err != nil {
		return Policy{}, err
	}
	result, err := s.DB.ExecContext(ctx, `UPDATE cluster_sync_policies SET mode=?,revision=revision+1,config_ciphertext=?,report_ciphertext=?,next_run_at=?,scan_id='',snapshot_id='',plan_id='',job_id='',last_error='' WHERE id=? AND revision=?`, mode, cfg, empty, next, p.ID, p.Version)
	if err != nil {
		return Policy{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return Policy{}, store.ErrConflict
	}
	return Get(ctx, s, p.ID)
}

// Publish fences the report against cancellation, expired leases and policy changes.
func Publish(ctx context.Context, s *store.Store, p Policy, j store.Job, entries []Entry, reason string) error {
	var scan string
	var err error
	if reason == "" {
		scan, err = store.ID()
		if err != nil {
			return err
		}
	} else {
		entries = []Entry{}
	}
	enc, err := s.Encrypt("cluster-report:"+p.ID, entries)
	if err != nil {
		return err
	}
	if len(enc) > 8<<20 {
		return errors.New("集群报告超过容量上限，请缩小策略范围")
	}
	result, err := s.DB.ExecContext(ctx, `UPDATE cluster_sync_policies SET report_ciphertext=?,last_scan_at=UTC_TIMESTAMP(6),last_error=?,scan_id=?,snapshot_id='',plan_id='' WHERE id=? AND revision=? AND job_id=? AND EXISTS (SELECT 1 FROM jobs WHERE id=? AND state='running' AND lease_owner=? AND fencing_token=? AND lease_until>UTC_TIMESTAMP(6) AND cancel_requested=FALSE)`, enc, reason, scan, p.ID, p.Version, j.ID, j.ID, j.LeaseOwner, j.FencingToken)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return store.ErrLeaseLost
	}
	return nil
}

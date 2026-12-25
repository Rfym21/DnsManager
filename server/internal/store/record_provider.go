package store

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

// RecordProvider returns a request-local, fail-closed view for delegated users.
// Optional interfaces for logs, groups, aliases and weight aggregates are
// intentionally absent because those operations can expose other records.
func (s *Store) RecordProvider(ctx context.Context, p Principal, domainID string, provider dns.Provider) (dns.Provider, error) {
	return s.GuardedRecordProvider(ctx, p, domainID, provider, nil)
}

// GuardedRecordProvider also verifies the caller's lease and cancellation
// immediately after slow delegated lookups, before each external mutation.
func (s *Store) GuardedRecordProvider(ctx context.Context, p Principal, domainID string, provider dns.Provider, guard func() error) (dns.Provider, error) {
	access, err := s.RecordAccess(ctx, p, domainID)
	if err != nil {
		return nil, err
	}
	if !access.Can("dns:read") && !access.Can("dns:write") {
		return nil, ErrForbidden
	}
	if !access.Restricted {
		return provider, nil
	}
	return &delegatedProvider{source: provider, s: s, p: p, domainID: domainID, access: access, guard: guard}, nil
}

type delegatedProvider struct {
	source   dns.Provider
	s        *Store
	p        Principal
	domainID string
	access   RecordAccess
	guard    func() error
	mu       sync.Mutex
	rows     []dns.Record
	sort     string
	desc     bool
}

func (d *delegatedProvider) Descriptor() dns.Descriptor {
	desc := d.source.Descriptor()
	c := &desc.Capabilities
	c.Groups, c.Aliases, c.WeightGroups, c.Logs, c.CreateDomain = false, false, false, false, false
	return desc
}
func (*delegatedProvider) Validate(context.Context) error { return ErrForbidden }
func (*delegatedProvider) ListDomains(context.Context, dns.ListOptions) (dns.DomainPage, error) {
	return dns.DomainPage{}, ErrForbidden
}
func (*delegatedProvider) CreateDomain(context.Context, string) (dns.Domain, error) {
	return dns.Domain{}, ErrForbidden
}
func (d *delegatedProvider) Lines(ctx context.Context) ([]dns.Line, error) {
	return d.source.Lines(ctx)
}
func (d *delegatedProvider) MinTTL(ctx context.Context) (int, error) { return d.source.MinTTL(ctx) }

func (d *delegatedProvider) current(ctx context.Context, scope string) error {
	u, err := d.s.User(ctx, d.p.User.ID)
	if err != nil || !u.Enabled || u.Role != d.p.User.Role {
		return ErrForbidden
	}
	if d.p.Token {
		var active int
		if err = d.s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM api_tokens WHERE user_id=? AND token_hash=? AND expires_at>UTC_TIMESTAMP(6)", u.ID, d.p.TokenHash).Scan(&active); err != nil || active != 1 {
			return ErrForbidden
		}
	} else if d.p.SessionHash != "" {
		var active int
		if err = d.s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE user_id=? AND token_hash=? AND expires_at>UTC_TIMESTAMP(6)", u.ID, d.p.SessionHash).Scan(&active); err != nil || active != 1 {
			return ErrForbidden
		}
	}
	access, err := d.s.RecordAccess(ctx, d.p, d.domainID)
	if err != nil {
		return err
	}
	if !access.Restricted || access.Revision != d.access.Revision || !access.Can(scope) {
		return ErrForbidden
	}
	return nil
}

// Bound the scan, authorize before filtering and count only visible rows. Cache
// only within this request so paginated exports need one scan of the zone.
func (d *delegatedProvider) ListRecords(ctx context.Context, opts dns.ListOptions) (dns.RecordPage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if opts.GroupID != "" {
		return dns.RecordPage{}, ErrForbidden
	}
	if d.rows == nil || d.sort != opts.Sort || d.desc != opts.Desc {
		visible := []dns.Record{}
		seen := map[string]bool{}
		for page := 1; ; page++ {
			if err := ctx.Err(); err != nil {
				return dns.RecordPage{}, err
			}
			res, err := d.source.ListRecords(ctx, dns.ListOptions{Page: page, PageSize: 500, Sort: opts.Sort, Desc: opts.Desc})
			if err != nil || len(seen)+len(res.Rows) > 100000 || page > 2000 {
				return dns.RecordPage{}, errors.New("无法完整读取授权记录")
			}
			for _, record := range res.Rows {
				if record.ID == "" || seen[record.ID] {
					return dns.RecordPage{}, errors.New("无法核对记录标识")
				}
				seen[record.ID] = true
				if d.access.Allows(record.Name, record.Type, "read") {
					record.Metadata = nil
					visible = append(visible, record)
				}
			}
			if len(seen) >= res.Total {
				break
			}
			if len(res.Rows) == 0 {
				return dns.RecordPage{}, errors.New("无法完整读取授权记录")
			}
		}
		d.rows, d.sort, d.desc = visible, opts.Sort, opts.Desc
	}
	if err := d.current(ctx, "dns:read"); err != nil {
		return dns.RecordPage{}, err
	}
	return dns.VisibleRecordPage(d.rows, opts), nil
}

// Some providers accept an account-wide ID. Verify it belongs to this zone
// before fetching the current owner, and never distinguish hidden from missing.
func (d *delegatedProvider) existing(ctx context.Context, id, action string) (dns.Record, error) {
	if _, err := d.ListRecords(ctx, dns.ListOptions{Page: 1, PageSize: 1}); err != nil {
		return dns.Record{}, err
	}
	d.mu.Lock()
	found := false
	for _, r := range d.rows {
		if r.ID == id {
			found = true
			break
		}
	}
	d.mu.Unlock()
	if !found {
		return dns.Record{}, dns.ErrNotFound
	}
	record, err := d.source.GetRecord(ctx, id)
	if err != nil || record.ID != id || !d.access.Allows(record.Name, record.Type, "read") {
		return dns.Record{}, dns.ErrNotFound
	}
	if !d.access.Allows(record.Name, record.Type, action) {
		return dns.Record{}, ErrForbidden
	}
	if err = d.current(ctx, "dns:read"); err != nil {
		return dns.Record{}, err
	}
	return record, nil
}
func (d *delegatedProvider) GetRecord(ctx context.Context, id string) (dns.Record, error) {
	r, err := d.existing(ctx, id, "read")
	r.Metadata = nil
	return r, err
}

// Do not echo a provider response that might contain a conflicting hidden RR.
func delegationWriteError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, dns.ErrCapability) {
		return dns.ErrCapability
	}
	if errors.Is(err, dns.ErrConflict) {
		return dns.ErrConflict
	}
	var remote *dns.RemoteError
	var network net.Error
	if errors.As(err, &remote) && remote.UnknownResult || errors.As(err, &network) || errors.Is(err, context.DeadlineExceeded) {
		return &dns.RemoteError{UnknownResult: true, Message: "平台结果尚未确认"}
	}
	return errors.New("平台未能完成此记录操作")
}
func (d *delegatedProvider) withWrite(ctx context.Context, write func() error) error {
	release, err := d.s.LockResources(ctx, []string{"user-grants:" + d.p.User.ID})
	if err != nil {
		return err
	}
	defer release()
	if err = d.current(ctx, "dns:write"); err != nil {
		return err
	}
	if d.guard != nil {
		if err = d.guard(); err != nil {
			return err
		}
	}
	err = write()
	d.mu.Lock()
	d.rows = nil
	d.mu.Unlock()
	return delegationWriteError(err)
}
func (d *delegatedProvider) write(ctx context.Context, id string, record dns.Record, create bool) (dns.Record, error) {
	if d.source.Descriptor().Capabilities.ZoneTTL && record.TTL != 1 {
		return dns.Record{}, ErrForbidden
	}
	action := "update"
	if create {
		action = "create"
	}
	record.Type = strings.ToUpper(strings.TrimSpace(record.Type))
	if !d.access.Allows(record.Name, record.Type, action) {
		return dns.Record{}, ErrForbidden
	}
	host, err := dns.CanonicalRecordHost(record.Name, d.access.zone)
	if err != nil {
		return dns.Record{}, ErrForbidden
	}
	record.Name = strings.TrimSuffix(host, "."+d.access.zone)
	if host == d.access.zone {
		record.Name = "@"
	} else if record.Name == d.access.zone || strings.HasSuffix(record.Name, "."+d.access.zone) {
		return dns.Record{}, ErrForbidden
	}
	record.ID = id
	record.Metadata = nil
	if create {
		record.Version = ""
	} else {
		old, e := d.existing(ctx, id, action)
		if e != nil {
			return dns.Record{}, e
		}
		if record.Enabled != old.Enabled && (!d.access.Allows(old.Name, old.Type, "status") || !d.access.Allows(record.Name, record.Type, "status")) {
			return dns.Record{}, ErrForbidden
		}
		rawVersion := dns.RecordVersion(old)
		old.Metadata = nil
		if record.Version != "" && record.Version != dns.RecordVersion(old) {
			return dns.Record{}, dns.ErrConflict
		}
		record.Version = rawVersion
	}
	var result dns.Record
	err = d.withWrite(ctx, func() error {
		var e error
		if create {
			result, e = d.source.CreateRecord(ctx, record)
		} else {
			result, e = d.source.UpdateRecord(ctx, id, record)
		}
		return e
	})
	if err != nil {
		return dns.Record{}, err
	}
	if !d.access.Allows(result.Name, result.Type, "read") {
		return dns.Record{}, &dns.RemoteError{UnknownResult: true, Message: "平台响应与授权记录不相符"}
	}
	result.Metadata = nil
	result.Version = ""
	return result, nil
}
func (d *delegatedProvider) CreateRecord(ctx context.Context, r dns.Record) (dns.Record, error) {
	return d.write(ctx, "", r, true)
}
func (d *delegatedProvider) UpdateRecord(ctx context.Context, id string, r dns.Record) (dns.Record, error) {
	return d.write(ctx, id, r, false)
}
func (d *delegatedProvider) DeleteRecord(ctx context.Context, id string) error {
	if _, err := d.existing(ctx, id, "delete"); err != nil {
		return err
	}
	return d.withWrite(ctx, func() error { return d.source.DeleteRecord(ctx, id) })
}
func (d *delegatedProvider) SetStatus(ctx context.Context, id string, enabled bool) error {
	if _, err := d.existing(ctx, id, "status"); err != nil {
		return err
	}
	return d.withWrite(ctx, func() error { return d.source.SetStatus(ctx, id, enabled) })
}
func (d *delegatedProvider) SetRemark(ctx context.Context, id, remark string) error {
	if _, err := d.existing(ctx, id, "update"); err != nil {
		return err
	}
	return d.withWrite(ctx, func() error { return d.source.SetRemark(ctx, id, remark) })
}

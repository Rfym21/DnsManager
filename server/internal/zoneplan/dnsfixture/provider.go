// Package dnsfixture supplies deterministic in-memory DNS accounts for
// isolated plan, worker and failure-path tests. It never makes HTTP calls.
package dnsfixture

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

// Counts distinguishes creation from replacement and records failed attempts.
type Counts struct{ Reads, Creates, Updates, Deletes, Retries int }

// Provider implements the DNS port. Set Delay and Fault before starting work.
type Provider struct {
	Delay      time.Duration
	Fault      func(call int, page dns.ListOptions, result *dns.RecordPage) error
	mu         sync.Mutex
	descriptor dns.Descriptor
	rows       []dns.Record
	counts     Counts
	failedPage int
	next       int
	versioned  bool
}

// New creates an independent account with a private copy of the supplied rows.
func New(kind string, rows []dns.Record) *Provider {
	descriptor, ok := dns.Lookup(kind)
	if !ok {
		panic("unknown fixture provider")
	}
	p := &Provider{descriptor: descriptor, rows: slices.Clone(rows), next: len(rows) + 1}
	for i := range p.rows {
		if p.rows[i].ID == "" {
			p.rows[i].ID = strconv.Itoa(i + 1)
		}
	}
	return p
}

// Records generates a stable set in the documentation address range.
func Records(n int) []dns.Record {
	rows := make([]dns.Record, n)
	for i := range n {
		rows[i] = dns.Record{ID: strconv.Itoa(i + 1), Name: fmt.Sprintf("host-%05d", i), Type: "A", Value: fmt.Sprintf("192.0.2.%d", 1+i%254), Line: "0", Enabled: true, TTL: 300}
	}
	return rows
}

// Pair reproduces the six business groups in the migration acceptance sample.
func Pair() (*Provider, *Provider) {
	row := func(name, typ, value string) dns.Record {
		return dns.Record{Name: name, Type: typ, Value: value, TTL: 300, Line: "0", Enabled: true, Version: "initial"}
	}
	www := row("www", "A", "192.0.2.10")
	edge := row("edge", "A", "192.0.2.30")
	edge.Line = "1"
	edge.Proxied = true
	left := New("cloudflare", []dns.Record{www, row("api", "AAAA", "2001:db8::10"), row("static", "CNAME", "www.example.test."), row("mail", "A", "192.0.2.20"), edge})
	right := New("dnspod", []dns.Record{www, row("mail", "A", "192.0.2.21"), row("legacy", "TXT", "keep")})
	left.versioned, right.versioned = true, true
	return left, right
}

// Counts returns a consistent counter snapshot.
func (p *Provider) Counts() Counts { p.mu.Lock(); defer p.mu.Unlock(); return p.counts }

// Descriptor returns the modeled vendor's capabilities.
func (p *Provider) Descriptor() dns.Descriptor { return p.descriptor }

// ListRecords reads a page with optional latency and fault injection.
func (p *Provider) ListRecords(ctx context.Context, o dns.ListOptions) (dns.RecordPage, error) {
	if p.Delay > 0 {
		timer := time.NewTimer(p.Delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return dns.RecordPage{}, ctx.Err()
		case <-timer.C:
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.counts.Reads++
	if o.Page < 1 {
		o.Page = 1
	}
	if o.PageSize < 1 {
		o.PageSize = 20
	}
	if p.failedPage == o.Page {
		p.counts.Retries++
	}
	p.failedPage = 0
	start := min(len(p.rows), (o.Page-1)*o.PageSize)
	end := min(len(p.rows), start+o.PageSize)
	page := dns.RecordPage{Total: len(p.rows), Rows: slices.Clone(p.rows[start:end])}
	if p.Fault != nil {
		if err := p.Fault(p.counts.Reads, o, &page); err != nil {
			p.failedPage = o.Page
			return dns.RecordPage{}, err
		}
	}
	return page, nil
}

// GetRecord reads one row by its vendor-local ID.
func (p *Provider) GetRecord(_ context.Context, id string) (dns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.counts.Reads++
	for _, r := range p.rows {
		if r.ID == id {
			return r, nil
		}
	}
	return dns.Record{}, dns.ErrNotFound
}

// CreateRecord adds a row and assigns a deterministic ID.
func (p *Provider) CreateRecord(_ context.Context, r dns.Record) (dns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.counts.Creates++
	r.ID = strconv.Itoa(p.next)
	if p.versioned {
		r.Version = "created-" + r.ID
	}
	p.next++
	p.rows = append(p.rows, r)
	return r, nil
}

// UpdateRecord replaces a row by ID.
func (p *Provider) UpdateRecord(_ context.Context, id string, r dns.Record) (dns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.counts.Updates++
	for i, row := range p.rows {
		if row.ID == id {
			if p.versioned {
				if r.Version != "" && r.Version != row.Version && r.Version != dns.RecordVersion(row) {
					return dns.Record{}, dns.ErrConflict
				}
				r.Version = "updated-" + strconv.Itoa(p.counts.Updates)
			}
			r.ID = id
			p.rows[i] = r
			return r, nil
		}
	}
	return dns.Record{}, dns.ErrNotFound
}

// DeleteRecord removes a row by ID.
func (p *Provider) DeleteRecord(_ context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.counts.Deletes++
	for i, row := range p.rows {
		if row.ID == id {
			p.rows = slices.Delete(p.rows, i, i+1)
			return nil
		}
	}
	return dns.ErrNotFound
}

// SetStatus changes only the enabled flag.
func (p *Provider) SetStatus(ctx context.Context, id string, enabled bool) error {
	r, err := p.GetRecord(ctx, id)
	if err != nil {
		return err
	}
	r.Enabled = enabled
	_, err = p.UpdateRecord(ctx, id, r)
	return err
}

// SetRemark updates the modeled remark.
func (p *Provider) SetRemark(ctx context.Context, id, remark string) error {
	r, err := p.GetRecord(ctx, id)
	if err != nil {
		return err
	}
	r.Remark = remark
	_, err = p.UpdateRecord(ctx, id, r)
	return err
}

// Lines returns the fixture's default line.
func (*Provider) Lines(context.Context) ([]dns.Line, error) {
	return []dns.Line{{ID: "0", Name: "默认"}}, nil
}

// MinTTL returns the fixture minimum TTL.
func (*Provider) MinTTL(context.Context) (int, error) { return 60, nil }

// Validate does not access external services.
func (*Provider) Validate(context.Context) error { return nil }

// ListDomains returns only the reserved test name.
func (*Provider) ListDomains(context.Context, dns.ListOptions) (dns.DomainPage, error) {
	return dns.DomainPage{Total: 1, Rows: []dns.Domain{{Name: "example.test", ID: "test-zone"}}}, nil
}

// CreateDomain is disabled for these fixed accounts.
func (*Provider) CreateDomain(context.Context, string) (dns.Domain, error) {
	return dns.Domain{}, dns.ErrCapability
}

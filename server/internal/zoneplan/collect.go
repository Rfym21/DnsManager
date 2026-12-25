package zoneplan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

const (
	pageSize      = 100
	maxRecords    = 100000
	maxPlainBytes = 64 << 20
)

// ErrIncomplete marks a scan that cannot be trusted as a complete zone.
var ErrIncomplete = errors.New("DNS 采集不完整或采集期间记录发生变化，请重新采集")

// A provider may supply a stable zone version. We also re-read and compare
// every row because several vendors supply per-record timestamps only.
type versioned interface {
	ZoneVersion(context.Context) (string, error)
}

// Read verifies two independent scans. A failing scan never yields partial rows.
func Read(ctx context.Context, d store.Domain, p dns.Provider) ([]dns.Record, error) {
	var progress Snapshot
	err := collect(ctx, d, p, &progress)
	if err != nil {
		return nil, err
	}
	return progress.Records, nil
}

func collect(ctx context.Context, d store.Domain, p dns.Provider, result *Snapshot) error {
	zone, err := dns.CanonicalName(d.ASCIIName)
	if err != nil || p == nil || d.Provider == "" || p.Descriptor().ID != d.Provider {
		return errInvalid
	}
	v, hasVersion := p.(versioned)
	var before string
	if hasVersion {
		before, err = v.ZoneVersion(ctx)
		if err != nil || before == "" {
			return ErrIncomplete
		}
	}
	first, expected, err := scan(ctx, p, zone, d.Provider, result)
	if err != nil {
		return err
	}
	_, actual, err := scan(ctx, p, zone, d.Provider, nil)
	if err != nil {
		return err
	}
	if expected != actual {
		return ErrIncomplete
	}
	if hasVersion {
		after, err := v.ZoneVersion(ctx)
		if err != nil || before != after {
			return ErrIncomplete
		}
	}
	result.Records = first
	return ctx.Err()
}

func scan(ctx context.Context, p dns.Provider, zone, provider string, progress *Snapshot) ([]dns.Record, [32]byte, error) {
	var zero [32]byte
	var rows []dns.Record
	total := -1
	ids := map[string]bool{}
	bytes := 0
	for page := 1; total < 0 || len(rows) < total; page++ {
		if err := ctx.Err(); err != nil {
			return nil, zero, err
		}
		response, err := dns.ListSnapshotRecords(ctx, p, dns.ListOptions{Page: page, PageSize: pageSize})
		if err != nil {
			if ctx.Err() != nil {
				return nil, zero, ctx.Err()
			}
			// Remote errors may echo the submitted value, URL or credentials.
			return nil, zero, ErrIncomplete
		}
		if total < 0 {
			total = response.Total
		}
		if total < 0 || total > maxRecords || response.Total != total || len(response.Rows) != min(pageSize, total-len(rows)) {
			return nil, zero, ErrIncomplete
		}
		for _, r := range response.Rows {
			if strings.TrimSpace(r.ID) == "" || ids[r.ID] || r.Value == "" && len(r.Values) == 0 && r.Type != "TXT" {
				return nil, zero, ErrIncomplete
			}
			if _, err := identify(r, zone, provider); err != nil {
				return nil, zero, ErrIncomplete
			}
			ids[r.ID] = true
			data, err := json.Marshal(r)
			if err != nil {
				return nil, zero, ErrIncomplete
			}
			bytes += len(data)
			if bytes > maxPlainBytes {
				return nil, zero, ErrCapacity
			}
			rows = append(rows, r)
		}
		if progress != nil {
			progress.PageCount = page
			progress.RecordCount = len(rows)
		}
	}
	digest, err := orderAndDigest(rows)
	return rows, digest, err
}

// IDs are stable within a provider account. Include them and the complete raw
// row (including version) when detecting equal-count replacement during a scan.
func orderAndDigest(rows []dns.Record) ([32]byte, error) {
	slices.SortStableFunc(rows, func(a, b dns.Record) int { return strings.Compare(a.ID, b.ID) })
	h := sha256.New()
	encoder := json.NewEncoder(h)
	for _, r := range rows {
		if encoder.Encode(r) != nil {
			return [32]byte{}, errInvalid
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

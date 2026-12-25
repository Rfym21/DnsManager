package zoneplan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/backup"
	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan/dnsfixture"
)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	box, err := cryptobox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(t.Context(), "sqlite:"+filepath.Join(t.TempDir(), "zones.db"), box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err = s.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	return s
}
func addDomain(t *testing.T, s *store.Store, kind string) store.Domain {
	t.Helper()
	a, err := s.SaveAccount(t.Context(), store.Account{Name: kind, Provider: kind, Config: map[string]string{}}, true)
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.AddDomain(t.Context(), store.Domain{AccountID: a.ID, Name: "example.test", ASCIIName: "example.test", ProviderDomainID: "zone-" + a.ID})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func memoryPeak(ctx context.Context, peak chan<- uint64) {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var high uint64
	for {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		high = max(high, m.HeapAlloc)
		select {
		case <-ctx.Done():
			peak <- high
			return
		case <-ticker.C:
		}
	}
}

func TestZonePlanLoadProfile(t *testing.T) {
	if os.Getenv("ZONEPLAN_PROFILE") != "1" {
		t.Skip("opt in to the offline 20-run latency profile")
	}
	s := newStore(t)
	left, right := addDomain(t, s, "cloudflare"), addDomain(t, s, "dnspod")
	a := dnsfixture.New(left.Provider, dnsfixture.Records(10000))
	b := dnsfixture.New(right.Provider, dnsfixture.Records(10000))
	a.Delay = 20 * time.Millisecond
	b.Delay = a.Delay
	var samples []time.Duration
	var peak uint64
	var firstBytes int64
	for i := range 20 {
		runtime.GC()
		var initial runtime.MemStats
		runtime.ReadMemStats(&initial)
		ctx, cancel := context.WithCancel(t.Context())
		ch := make(chan uint64, 1)
		go memoryPeak(ctx, ch)
		start := time.Now()
		source, err := Capture(ctx, s, left, a, "plan")
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		target, err := Capture(ctx, s, right, b, "plan")
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		diff, err := Compare(source, target)
		if err != nil || len(diff) != 10000 {
			cancel()
			t.Fatal(len(diff), err)
		}
		for _, g := range diff {
			if g.Kind != "same" {
				cancel()
				t.Fatal(g.Kind)
			}
		}
		samples = append(samples, time.Since(start))
		cancel()
		high := <-ch
		if high > initial.HeapAlloc {
			peak = max(peak, high-initial.HeapAlloc)
		}
		if i == 0 {
			firstBytes = source.SizeBytes + target.SizeBytes
		} else if source.SizeBytes+target.SizeBytes != 0 {
			t.Fatal("unexpected duplicate payload")
		}
		t.Logf("run %02d: %v", i+1, samples[i])
	}
	slices.Sort(samples)
	if a.Counts() != (dnsfixture.Counts{Reads: 4000}) || b.Counts() != a.Counts() {
		t.Fatal(a.Counts(), b.Counts())
	}
	used, err := Usage(t.Context(), s)
	if err != nil || used != firstBytes {
		t.Fatal(used, err)
	}
	t.Logf("median=%s p95=%s peak_heap_delta=%d first_payload_bytes=%d total_payload_bytes=%d counts_per_side=%+v", (samples[9]+samples[10])/2, samples[18], peak, firstBytes, used, a.Counts())
}

func TestZonePlanStorageProfile(t *testing.T) {
	if os.Getenv("ZONEPLAN_PROFILE") != "1" {
		t.Skip("opt in to the offline archive growth profile")
	}
	s := newStore(t)
	left, right := addDomain(t, s, "cloudflare"), addDomain(t, s, "dnspod")
	rows := dnsfixture.Records(10000)
	for _, stage := range []string{"baseline", "first", "duplicate", "changed"} {
		if stage != "baseline" {
			if stage == "changed" {
				rows[0].Value = "192.0.2.255"
			}
			for _, d := range []store.Domain{left, right} {
				if _, err := Save(t.Context(), s, d, rows, "manual"); err != nil {
					t.Fatal(err)
				}
			}
		}
		runtime.GC()
		var initial runtime.MemStats
		runtime.ReadMemStats(&initial)
		ctx, cancel := context.WithCancel(t.Context())
		ch := make(chan uint64, 1)
		go memoryPeak(ctx, ch)
		snapshot, _, err := backup.Capture(ctx, s, true)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "test.enc")
		if err = backup.Write(path, s.Box, snapshot); err != nil {
			cancel()
			t.Fatal(err)
		}
		cancel()
		peak := <-ch
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		used, err := Usage(t.Context(), s)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("stage=%s payload=%d archive_plain=%d archive_file=%d backup_peak_heap_delta=%d", stage, used, len(raw), info.Size(), peak-initial.HeapAlloc)
	}
}

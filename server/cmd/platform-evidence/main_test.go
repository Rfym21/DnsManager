package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

func TestCatalogBaseline(t *testing.T) {
	entries, err := inventory()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkInventory(entries); err != nil {
		t.Fatal(err)
	}
	if err := checkInventory(entries[1:]); err == nil || !strings.Contains(err.Error(), "22") || !strings.Contains(err.Error(), "23") {
		t.Fatalf("missing adapter should show actual and expected counts: %v", err)
	}
	entries[0].ID = "unknown"
	if err := checkInventory(entries); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("adapter replaced at same count: %v", err)
	}
}

func TestExcludeChallengeProviders(t *testing.T) {
	items := append(dns.Metadata(), dns.Descriptor{Category: "certificate", ID: "challenge-only", Implemented: true})
	entries, err := dnsInventory(items)
	if err != nil || len(entries) != 23 {
		t.Fatalf("included challenge provider: %v, %d", err, len(entries))
	}
}

func TestEvidencePerOperation(t *testing.T) {
	root := "../../.."
	data, err := build(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := save(root, data, true); err != nil {
		t.Fatal(err)
	}
	var listed, unverified bool
	for _, p := range data.Platforms {
		for _, o := range p.Operations {
			if p.ID == "cloudflare" && o.ID == "list_records" {
				listed = o.Read == nil && o.Write == nil && o.Mock != nil && strings.Contains(o.Mock.Source, "TestCloudflareCRUDAndPauseRoot")
			}
			if p.ID == "cloudflare" && o.ID == "create_domain" {
				unverified = o.Mock == nil
			}
		}
	}
	if !listed || !unverified {
		t.Fatal("expected operation-specific evidence and a separate unverified declaration")
	}
}

func TestRejectInvalidEvidence(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "docs"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "receipt.md"), []byte("test"), 0644); err != nil {
		t.Fatal(err)
	}
	entries := []platform{{Kind: "dns", ID: "alpha", Operations: []operation{{ID: "list_records"}}}}
	good := batch{"read", "2026-12-25", "2.3.3", []claim{{"dns", "alpha", "list_records", "docs/receipt.md"}}}
	for _, bad := range []batch{
		{"auto", good.Date, good.Version, good.Claims}, {good.Level, "2026-02-31", good.Version, good.Claims},
		{good.Level, good.Date, "", good.Claims}, {good.Level, good.Date, good.Version, []claim{{"dns", "alpha", "other", "docs/receipt.md"}}},
		{good.Level, good.Date, good.Version, []claim{{"dns", "alpha", "list_records", "docs/lost.md"}}},
		{"mock", good.Date, good.Version, []claim{{"dns", "alpha", "list_records", "server/internal/providers/dns/provider_test.go#TestMissing"}}},
	} {
		if err := attach(root, entries, bad); err == nil {
			t.Fatalf("invalid evidence accepted: %+v", bad)
		}
	}
	if err := attach(root, entries, good); err != nil {
		t.Fatal(err)
	}
	op := entries[0].Operations[0]
	if op.Read == nil || op.Mock != nil || op.Write != nil {
		t.Fatalf("read-only evidence promoted: %+v", op)
	}
	if err := attach(root, entries, good); err == nil {
		t.Fatal("duplicate evidence accepted")
	}
}

func TestCheckReportsStaleFileWithoutWriting(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"docs", "web/src/generated"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	data := catalog{Date: "2026-12-25", Version: "2.3.3-dev"}
	for _, file := range []string{"docs/platform-matrix.md", "web/src/generated/platform-evidence.json"} {
		if err := save(root, data, false); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, file)
		if err := os.WriteFile(path, []byte("old\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := save(root, data, true); err == nil || !strings.Contains(err.Error(), file+":1") || !strings.Contains(err.Error(), "- old") {
			t.Fatalf("expected stale diff for %s: %v", file, err)
		}
		if content, err := os.ReadFile(path); err != nil || string(content) != "old\n" {
			t.Fatalf("check rewrote %s: %v", file, err)
		}
	}
}

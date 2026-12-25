package automation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestAssetReminderDeduplicationAndFreeze(t *testing.T) {
	s := workerStore(t)
	r := Runner{Store: s}
	ctx := t.Context()
	t.Setenv("DNSMGR_DISABLE_ASSETS", "")
	id, _ := store.ID()
	name := "reminder-" + id + ".test"
	p := store.AssetProfile{Name: name, Registrar: "sample-registry", Owner: "billing-only", Renewal: "manual", Currency: "USD"}
	if err := s.SaveAsset(ctx, p); err != nil {
		t.Fatal(err)
	}
	var billID string
	t.Cleanup(func() {
		s.DB.Exec("DELETE FROM business_events WHERE event_key=?", "asset-bill:"+billID)
		s.DB.Exec("DELETE FROM asset_bills WHERE asset_name=?", name)
		s.DB.Exec("DELETE FROM domain_assets WHERE name=?", name)
		s.DB.Exec("DELETE FROM settings WHERE name='internal:asset_reminders'")
	})
	b := store.BillInput{Name: name, Registrar: p.Registrar, PeriodStart: "2024-01-01", PeriodEnd: "2024-12-31", DueDate: "2024-02-29", Currency: "USD", Due: "15.75", Paid: "5", Refund: "0", RemindOn: "2024-02-28"}
	settled := b
	settled.Currency = "CNY"
	settled.Paid = b.Due
	future := b
	future.Currency = "EUR"
	future.DueDate = "9999-12-31"
	future.RemindOn = future.DueDate
	if _, err := s.ImportAssetBills(ctx, []store.BillInput{b, settled, future}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.QueryRow("SELECT id FROM asset_bills WHERE asset_name=? AND currency='USD'", name).Scan(&billID); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		if err := r.assetReminders(ctx); err != nil {
			t.Fatal(err)
		}
		var count, marked int
		if err := s.DB.QueryRow("SELECT COUNT(*) FROM business_events WHERE event_key=?", "asset-bill:"+billID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if err := s.DB.QueryRow("SELECT COUNT(*) FROM asset_bills WHERE asset_name=? AND reminded=TRUE", name).Scan(&marked); err != nil {
			t.Fatal(err)
		}
		if count != want || marked != want {
			t.Fatalf("events=%d marked=%d want=%d", count, marked, want)
		}
	}
	check(0)
	if err := s.SetAssetReminders(ctx, true); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DNSMGR_DISABLE_ASSETS", "1")
	check(0)
	t.Setenv("DNSMGR_DISABLE_ASSETS", "")
	if err := s.SetAssetReminders(ctx, false); err != nil {
		t.Fatal(err)
	}
	check(0)
	if err := s.SetAssetReminders(ctx, true); err != nil {
		t.Fatal(err)
	}
	check(1)
	check(1)
	var eventID, enc string
	var raw json.RawMessage
	if err := s.DB.QueryRow("SELECT id,payload_ciphertext FROM business_events WHERE event_key=?", "asset-bill:"+billID).Scan(&eventID, &enc); err != nil {
		t.Fatal(err)
	}
	if err := s.Decrypt("business-event:"+eventID, enc, &raw); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{name, p.Owner, p.Registrar, b.Due} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("leaked data to notification channel")
		}
	}
	// Even after event retention, a stale import or partial payment cannot requeue the bill.
	if _, err := s.DB.Exec("DELETE FROM business_events WHERE id=?", eventID); err != nil {
		t.Fatal(err)
	}
	b.Paid = "7"
	b.Version = 1
	if _, err := s.ImportAssetBills(ctx, []store.BillInput{b}, true); err != nil {
		t.Fatal(err)
	}
	if err := r.assetReminders(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM business_events WHERE event_key=?", "asset-bill:"+billID).Scan(&n); err != nil || n != 0 {
		t.Fatal("duplicate after retention", err, n)
	}
}

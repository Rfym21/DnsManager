package store

import (
	"errors"
	"strings"
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
)

func TestAssetRegistrableNames(t *testing.T) {
	for name, want := range map[string]string{
		"App.EXAMPLE.Test.":               "example.test",
		"例子.test":                         "xn--fsqu00a.test",
		"a.b.example.co.uk":               "example.co.uk",
		"tenant.github.io":                "github.io",
		"foo..test":                       "",
		"co.uk":                           "",
		"ex.test..":                       "",
		"example":                         "",
		"192.0.2.1":                       "",
		"*.example.test":                  "",
		strings.Repeat("a", 64) + ".test": "",
	} {
		if _, got := assetRoot(name); got != want {
			t.Errorf("root of %q=%q want %q", name, got, want)
		}
	}
}

func TestAssetMoneyAndCalendar(t *testing.T) {
	b := BillInput{Name: "example.test", Registrar: "registry", PeriodStart: "2023-12-31", PeriodEnd: "2024-12-30", DueDate: "2024-02-29", Currency: "USD", Due: "0.30", Paid: "0.3", Refund: "0.2"}
	first, err := normalizeBill(b)
	if err != nil || first.Net != "0.10" {
		t.Fatalf("partial refund %#v %v", first, err)
	}
	b.Currency = "KWD"
	b.Refund = "0.001"
	other, err := normalizeBill(b)
	if err != nil || other.Net != "0.299" {
		t.Fatalf("three-digit precision %#v %v", other, err)
	}
	b.Currency = "JPY"
	b.Due = "42"
	b.Paid = "1"
	b.Refund = "0"
	yen, err := normalizeBill(b)
	if err != nil || yen.Net != "1" {
		t.Fatal(yen, err)
	}
	totals := makeBillReport([]BillItem{first, other, first, yen, first}).Totals
	if len(totals) != 3 || totals[0].Net != "1" || totals[1].Net != "0.299" || totals[2].Net != "0.30" || totals[2].Count != 3 {
		t.Fatal(totals)
	}
	for _, change := range []func(*BillInput){
		func(v *BillInput) { v.Name = "sub.example.test" },
		func(v *BillInput) { v.Due = "0.5" },
		func(v *BillInput) { v.Due = "-1" },
		func(v *BillInput) { v.Due = "10000000000000" },
		func(v *BillInput) { v.Due = "1e1" },
		func(v *BillInput) { v.Refund = "2" },
		func(v *BillInput) { v.Currency = "XXX" },
		func(v *BillInput) { v.DueDate = "2023-02-29" },
		func(v *BillInput) { v.PeriodEnd = "2022-12-31" },
		func(v *BillInput) { v.RemindOn = "2024-03-01" },
	} {
		invalid := b
		change(&invalid)
		if _, e := normalizeBill(invalid); e == nil {
			t.Errorf("accepted invalid bill %#v", invalid)
		}
	}
}

func TestAssetReplicaGuardAndBackupBinding(t *testing.T) {
	dialectFixtures(t, func(t *testing.T, s *Store, dsn string, box *cryptobox.Box) {
		ctx := t.Context()
		other := openDialectFixture(t, dsn, box)
		p := AssetProfile{Name: "example.test", Registrar: "Fixture", Owner: "operator", Renewal: "manual", Currency: "USD"}
		if err := s.SaveAsset(ctx, p); err != nil {
			t.Fatal(err)
		}
		b := BillInput{Name: p.Name, Registrar: p.Registrar, Currency: "USD", PeriodStart: "2023-12-31", PeriodEnd: "2024-12-30", DueDate: "2024-02-29", Due: "1.00", Paid: "1.00", Refund: "0.00"}
		release, err := s.LockResources(ctx, []string{AssetLedgerLock})
		if err != nil {
			t.Fatal(err)
		}
		_, err = other.ImportAssetBills(ctx, []BillInput{b}, true)
		release()
		if !errors.Is(err, ErrResourceBusy) {
			t.Fatalf("unguarded import %v", err)
		}
		if r, e := s.ImportAssetBills(ctx, []BillInput{b}, true); e != nil || r.Created != 1 {
			t.Fatal(r, e)
		}
		if r, e := other.ImportAssetBills(ctx, []BillInput{b}, true); e != nil || r.Skipped != 1 {
			t.Fatal(r, e)
		}
		for table, key := range map[string]string{"domain_assets": "name", "asset_bills": "id"} {
			var id, ciphertext string
			if err := s.DB.QueryRow("SELECT "+key+",data_ciphertext FROM "+table).Scan(&id, &ciphertext); err != nil {
				t.Fatal(err)
			}
			row := map[string]string{key: id, "data_ciphertext": ciphertext}
			get := func(column string) string { return row[column] }
			if err := VerifyEncryptedRow(box, table, get); err != nil {
				t.Fatal(err)
			}
			row[key] = "changed"
			if err := VerifyEncryptedRow(box, table, get); !errors.Is(err, ErrMasterKeyMismatch) {
				t.Fatalf("%s failed to check row binding", table)
			}
		}
	})
}

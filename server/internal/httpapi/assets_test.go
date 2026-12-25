package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/xuri/excelize/v2"
)

func assetZone(t *testing.T, a *API, provider, name string) store.Domain {
	t.Helper()
	account, err := a.Store.SaveAccount(t.Context(), store.Account{Name: provider + "-fixture", Provider: provider, Config: map[string]string{}}, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Store.DB.Exec("DELETE FROM provider_accounts WHERE id=?", account.ID) })
	d, err := a.Store.AddDomain(t.Context(), store.Domain{AccountID: account.ID, Name: name, ASCIIName: name, ProviderDomainID: account.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, q := range []string{"DELETE FROM sessions WHERE domain_id=?", "DELETE FROM domain_grants WHERE domain_id=?", "DELETE FROM domains WHERE id=?"} {
			if _, err := a.Store.DB.Exec(q, d.ID); err != nil {
				t.Error(err)
			}
		}
	})
	if _, err = a.Store.DB.Exec("UPDATE domains SET quicklogin_enabled=TRUE,expires_at=? WHERE id=?", time.Date(2028, 2, 29, 12, 0, 0, 0, time.UTC), d.ID); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAssetLedgerEndpoints(t *testing.T) {
	t.Setenv("DNSMGR_DISABLE_ASSETS", "")
	a := testAPI(t)
	admin, cookie, csrf := testUser(t, a, "admin")
	reader, restricted, limitedCSRF := testUser(t, a, "restricted")
	name := "asset-" + admin.ID + ".test"
	zone := assetZone(t, a, "cloudflare", name)
	assetZone(t, a, "dnspod", name)
	child := assetZone(t, a, "dnspod", "www."+name)
	t.Cleanup(func() {
		for _, q := range []string{"DELETE FROM asset_bills WHERE asset_name=?", "DELETE FROM domain_assets WHERE name=?"} {
			if _, err := a.Store.DB.Exec(q, name); err != nil {
				t.Error(err)
			}
		}
	})
	if _, err := a.Store.DB.Exec(`INSERT INTO domain_grants(user_id,domain_id,permissions) VALUES(?,?,'["dns:read"]')`, reader.ID, zone.ID); err != nil {
		t.Fatal(err)
	}
	quick, quickCSRF, err := a.Store.CreateSession(t.Context(), admin, zone.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/assets"
	for _, route := range []struct{ method, path string }{{"GET", ""}, {"PUT", ""}, {"GET", "/bills"}, {"POST", "/bills"}, {"GET", "/bills/export"}, {"PUT", "/reminders"}} {
		for _, auth := range [][2]string{{quick, quickCSRF}, {restricted, limitedCSRF}} {
			if w := requestAPI(a, route.method, base+route.path, auth[0], auth[1], nil); w.Code != 403 {
				t.Fatalf("unauthorized access %s %s: %d", route.method, route.path, w.Code)
			}
		}
	}
	raw, _ := store.ID()
	if _, err = a.Store.DB.Exec(`INSERT INTO api_tokens(id,user_id,name,token_hash,scopes,created_at,expires_at) VALUES(?,?,'fixture',?,'["*"]',UTC_TIMESTAMP(6),?)`, admin.ID, admin.ID, cryptobox.Hash(raw), time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", base+"/bills/export", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	a.Router.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("wildcard token was not denied: %d", w.Code)
	}
	if w = requestAPI(a, "PUT", base, cookie, "", nil); w.Code != 403 {
		t.Fatal("missing CSRF accepted")
	}
	call := func(method, path string, payload any, status int, out any) {
		t.Helper()
		resp := requestAPI(a, method, base+path, cookie, csrf, payload)
		if resp.Code != status {
			t.Fatalf("%s %s expected %d got %d: %s", method, path, status, resp.Code, resp.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(resp.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	readAsset := func() store.AssetItem {
		t.Helper()
		var result struct{ Items []store.AssetItem }
		call("GET", "", nil, 200, &result)
		var matches []store.AssetItem
		for _, item := range result.Items {
			if strings.HasSuffix(item.Name, name) {
				matches = append(matches, item)
			}
		}
		if len(matches) != 1 {
			t.Fatalf("expected one asset; got %v", matches)
		}
		return matches[0]
	}
	preview := readAsset()
	if preview.Version != 0 || len(preview.Sources) != 3 || preview.ExpiresOn != "2028-02-29" {
		t.Fatalf("unexpected preview %#v", preview)
	}
	p := store.AssetProfile{Name: name, Registrar: "=1+2", Owner: "sensitive-person", Renewal: "manual", ExpiresOn: "2028-03-01", Currency: "USD"}
	invalid := p
	invalid.Name = child.ASCIIName
	call("PUT", "", invalid, 422, nil)
	call("PUT", "", p, 200, nil)
	call("PUT", "", p, 409, nil)
	if _, err = a.Store.DB.Exec("DELETE FROM domains WHERE id=?", child.ID); err != nil {
		t.Fatal(err)
	}
	saved := readAsset()
	if len(saved.Sources) != 2 || len(saved.Observed) != 3 || saved.Observed[2].Active || saved.ExpiresOn != p.ExpiresOn || saved.Observed[0].ExpiresOn != "2028-02-29" {
		t.Fatalf("correction lost evidence %#v", saved)
	}
	var enc string
	if err = a.Store.DB.QueryRow("SELECT data_ciphertext FROM domain_assets WHERE name=?", name).Scan(&enc); err != nil || strings.Contains(enc, p.Owner) {
		t.Fatal("unexpected owner storage", err)
	}
	usd := store.BillInput{Name: name, Registrar: p.Registrar, PeriodStart: "2023-12-31", PeriodEnd: "2024-12-30", DueDate: "2024-02-29", Currency: "USD", Due: "28.09", Paid: "28.09", Refund: "8.08"}
	cny := usd
	cny.Currency = "CNY"
	cny.Paid = "9.08"
	cny.Refund = "0"
	writeBills := func(commit bool, status int, items ...store.BillInput) store.BillImport {
		t.Helper()
		var result store.BillImport
		call("POST", "/bills", map[string]any{"commit": commit, "items": items}, status, &result)
		return result
	}
	if batch := writeBills(false, 200, usd, cny, usd); batch.Created != 2 || batch.Skipped != 1 || len(batch.Totals) != 2 {
		t.Fatal(batch)
	}
	invalidBill := usd
	invalidBill.DueDate = "2025-02-29"
	writeBills(true, 422, cny, invalidBill)
	var report store.BillReport
	call("GET", "/bills?registrar=%3D1%2B2", nil, 200, &report)
	if len(report.Items) != 0 {
		t.Fatal("preview or failed import wrote bills")
	}
	if batch := writeBills(true, 200, usd, cny); batch.Created != 2 || batch.Totals[1].Net != "20.01" {
		t.Fatal(batch)
	}
	if batch := writeBills(true, 200, usd, cny); batch.Skipped != 2 || batch.Created != 0 {
		t.Fatal(batch)
	}
	usd.Refund = "10.00"
	writeBills(true, 409, usd)
	usd.Version = 1
	if batch := writeBills(true, 200, usd); batch.Updated != 1 || batch.Totals[0].Net != "18.09" {
		t.Fatal(batch)
	}
	p.Version = 1
	p.Registrar = "later"
	call("PUT", "", p, 200, nil)
	filters := "?month=2024-02&currency=USD&registrar=%3D1%2B2"
	call("GET", "/bills"+filters, nil, 200, &report)
	if len(report.Items) != 1 || report.Items[0].Net != "18.09" || report.Items[0].Version != 2 || len(report.Totals) != 1 {
		t.Fatal(report)
	}
	call("GET", "/bills?month=2024-13", nil, 422, nil)
	var file struct {
		Content string
		Total   int
	}
	call("GET", "/bills/export"+filters, nil, 200, &file)
	data, err := base64.StdEncoding.DecodeString(file.Content)
	if err != nil || file.Total != 1 {
		t.Fatal(err, file.Total)
	}
	book, err := excelize.OpenReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer book.Close()
	formula, _ := book.GetCellFormula("账单", "B2")
	value, _ := book.GetCellValue("账单", "B2")
	net, _ := book.GetCellValue("按币种汇总", "F2")
	if formula != "" || value != "=1+2" || net != "18.09" {
		t.Fatalf("unsafe or wrong export formula=%q registrar=%q net=%q", formula, value, net)
	}
	t.Setenv("DNSMGR_DISABLE_ASSETS", "1")
	call("GET", "", nil, 503, nil)
}

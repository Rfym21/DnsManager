package httpapi

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"

	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/xuri/excelize/v2"
)

func init() {
	registerFeatureRoutes(func(a *API, r chi.Router) {
		r.Get("/assets", a.listAssets)
		r.Put("/assets", a.saveAsset)
		r.Put("/assets/reminders", a.setAssetReminders)
		r.Get("/assets/bills", a.listAssetBills)
		r.Post("/assets/bills", a.importAssetBills)
		r.Get("/assets/bills/export", a.exportAssetBills)
	})
}

func (a *API) assetAccess(w http.ResponseWriter, r *http.Request) bool {
	p := principal(r)
	if !p.Admin() || p.Token || p.SessionHash == "" {
		a.fail(w, r, 403, "forbidden", "资产和费用仅允许管理员完整登录后访问")
		return false
	}
	if !store.AssetsEnabled() {
		a.fail(w, r, 503, "assets_disabled", "当前实例已停用资产与成本管理")
		return false
	}
	return true
}

func (a *API) assetFailure(w http.ResponseWriter, r *http.Request, err error) {
	var invalid store.AssetValidationError
	switch {
	case errors.As(err, &invalid):
		a.fail(w, r, 422, "invalid_asset", invalid.Error())
	case errors.Is(err, store.ErrConflict):
		a.fail(w, r, 409, "asset_changed", "资料已更新或同一账期存在冲突，请刷新并核对版本及注册商")
	case errors.Is(err, store.ErrAssetLimit):
		a.fail(w, r, 413, "export_limit", "超过 10 万条账单，请缩小筛选范围")
	default:
		a.internal(w, r, err)
	}
}

func (a *API) listAssets(w http.ResponseWriter, r *http.Request) {
	if !a.assetAccess(w, r) {
		return
	}
	items, err := a.Store.Assets(r.Context())
	if err != nil {
		a.assetFailure(w, r, err)
		return
	}
	enabled, err := a.Store.AssetRemindersEnabled(r.Context())
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]any{"items": items, "reminders_enabled": enabled})
}
func (a *API) saveAsset(w http.ResponseWriter, r *http.Request) {
	var body store.AssetProfile
	if !a.assetAccess(w, r) || !a.decode(w, r, &body) {
		return
	}
	if err := a.Store.SaveAsset(r.Context(), body); err != nil {
		a.assetFailure(w, r, err)
		return
	}
	send(w, 200, map[string]bool{"ok": true})
}
func (a *API) setAssetReminders(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if !a.assetAccess(w, r) || !a.decode(w, r, &body) {
		return
	}
	if body.Enabled == nil {
		a.fail(w, r, 422, "invalid_asset", "请选择是否启用账单提醒")
		return
	}
	if err := a.Store.SetAssetReminders(r.Context(), *body.Enabled); err != nil {
		a.assetFailure(w, r, err)
		return
	}
	send(w, 200, map[string]bool{"ok": true})
}
func (a *API) importAssetBills(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Items  []store.BillInput `json:"items"`
		Commit bool              `json:"commit"`
	}
	if !a.assetAccess(w, r) || !a.decode(w, r, &body) {
		return
	}
	result, err := a.Store.ImportAssetBills(r.Context(), body.Items, body.Commit)
	if err != nil {
		a.assetFailure(w, r, err)
		return
	}
	send(w, 200, result)
}
func (a *API) assetReport(w http.ResponseWriter, r *http.Request) (store.BillReport, bool) {
	if !a.assetAccess(w, r) {
		return store.BillReport{}, false
	}
	q := r.URL.Query()
	report, err := a.Store.AssetBills(r.Context(), q.Get("month"), q.Get("registrar"), q.Get("currency"))
	if err != nil {
		a.assetFailure(w, r, err)
		return store.BillReport{}, false
	}
	return report, true
}
func (a *API) listAssetBills(w http.ResponseWriter, r *http.Request) {
	if report, ok := a.assetReport(w, r); ok {
		send(w, 200, report)
	}
}
func (a *API) exportAssetBills(w http.ResponseWriter, r *http.Request) {
	report, ok := a.assetReport(w, r)
	if !ok {
		return
	}
	content, err := assetWorkbook(report)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	if err = a.Store.Audit(r.Context(), principal(r).User.ID, "asset.bill.export", "asset", "ledger", "", "", map[string]any{"format": "xlsx", "count": len(report.Items)}); err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]any{"content": content, "base64": true, "filename": "renewal-bills.xlsx", "content_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "total": len(report.Items)})
}

// Write strings for exact decimals and formula-like registrar names. The export
// contains historical invoices, never the current asset's owner or DNS sources.
func assetWorkbook(report store.BillReport) (string, error) {
	book := excelize.NewFile()
	defer book.Close()
	if err := book.SetSheetName("Sheet1", "账单"); err != nil {
		return "", err
	}
	if _, err := book.NewSheet("按币种汇总"); err != nil {
		return "", err
	}
	rows, err := book.NewStreamWriter("账单")
	if err != nil {
		return "", err
	}
	if err = rows.SetRow("A1", []any{"name", "registrar", "period_start", "period_end", "due_date", "currency", "due", "paid", "refund", "net", "remind_on", "reminded", "version"}); err != nil {
		return "", err
	}
	for i, v := range report.Items {
		if err = rows.SetRow("A"+strconv.Itoa(i+2), []any{v.Name, v.Registrar, v.PeriodStart, v.PeriodEnd, v.DueDate, v.Currency, v.Due, v.Paid, v.Refund, v.Net, v.RemindOn, v.Reminded, v.Version}); err != nil {
			return "", err
		}
	}
	if err = rows.Flush(); err != nil {
		return "", err
	}
	if err = book.SetSheetRow("按币种汇总", "A1", &[]string{"currency", "count", "due", "paid", "refund", "net"}); err != nil {
		return "", err
	}
	for i, v := range report.Totals {
		if err = book.SetSheetRow("按币种汇总", "A"+strconv.Itoa(i+2), &[]string{v.Currency, strconv.Itoa(v.Count), v.Due, v.Paid, v.Refund, v.Net}); err != nil {
			return "", err
		}
	}
	buf, err := book.WriteToBuffer()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/dns-manager/dnsmgr/server/internal/database"
)

// BillInput is one cumulative invoice, never an instruction to charge an account.
type BillInput struct {
	Name        string `json:"name"`
	Registrar   string `json:"registrar"`
	PeriodStart string `json:"period_start"`
	PeriodEnd   string `json:"period_end"`
	DueDate     string `json:"due_date"`
	Currency    string `json:"currency"`
	Due         string `json:"due"`
	Paid        string `json:"paid"`
	Refund      string `json:"refund"`
	RemindOn    string `json:"remind_on"`
	Version     int64  `json:"version"`
}

// BillItem includes the exact net cost and persistent notification state.
type BillItem struct {
	BillInput
	Net      string `json:"net"`
	Reminded bool   `json:"reminded"`
	amounts  billAmounts
}

// BillTotal represents amounts in just one currency, formatted in major units.
type BillTotal struct {
	Currency string `json:"currency"`
	Due      string `json:"due"`
	Paid     string `json:"paid"`
	Refund   string `json:"refund"`
	Net      string `json:"net"`
	Count    int    `json:"count"`
}

// BillReport groups the unique invoices and their currency totals.
type BillReport struct {
	Items  []BillItem  `json:"items"`
	Totals []BillTotal `json:"totals"`
}

// BillImport reports the changes a batch would make or has committed.
type BillImport struct {
	BillReport
	Created int `json:"created"`
	Updated int `json:"updated"`
	Skipped int `json:"skipped"`
}

// ErrAssetLimit requires a narrower filter, without returning partial totals.
var ErrAssetLimit = errors.New("asset bill report too large")

// At most 100,000 rows of 13 minor-unit digits fit into an int64 total.
const billReportLimit = 100000

type billAmounts struct{ due, paid, refund int64 }

func parseBillMoney(raw string, scale int) (int64, bool) {
	value := strings.TrimSpace(raw)
	whole, frac, dot := strings.Cut(value, ".")
	if whole == "" || dot && frac == "" || len(frac) > scale || len(whole)+scale > 13 {
		return 0, false
	}
	digits := whole + frac + strings.Repeat("0", scale-len(frac))
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	amount, err := strconv.ParseInt(digits, 10, 64)
	return amount, err == nil
}

func billMoney(minor int64, scale int) string {
	s := strconv.FormatInt(minor, 10)
	if scale == 0 {
		return s
	}
	if len(s) <= scale {
		s = strings.Repeat("0", scale+1-len(s)) + s
	}
	return s[:len(s)-scale] + "." + s[len(s)-scale:]
}

func normalizeBill(b BillInput) (BillItem, error) {
	ascii, root := assetRoot(b.Name)
	b.Registrar = strings.TrimSpace(b.Registrar)
	if root == "" || ascii != root || !assetText(b.Registrar) || b.Version < 0 {
		return BillItem{}, AssetValidationError("请核对账单的注册域、注册商和版本")
	}
	b.Name = root
	if !assetDay(b.PeriodStart) || !assetDay(b.PeriodEnd) || !assetDay(b.DueDate) || b.PeriodStart > b.PeriodEnd {
		return BillItem{}, AssetValidationError("账期或应付日期无效，结束日不能早于开始日")
	}
	if b.RemindOn != "" && (!assetDay(b.RemindOn) || b.RemindOn > b.DueDate) {
		return BillItem{}, AssetValidationError("提醒日期无效或晚于应付日")
	}
	b.Currency = strings.ToUpper(strings.TrimSpace(b.Currency))
	scale, ok := assetCurrency(b.Currency)
	if !ok {
		return BillItem{}, AssetValidationError("请填写有效的三位 ISO 货币代码")
	}
	due, ok1 := parseBillMoney(b.Due, scale)
	paid, ok2 := parseBillMoney(b.Paid, scale)
	refund, ok3 := parseBillMoney(b.Refund, scale)
	if !ok1 || !ok2 || !ok3 || refund > paid {
		return BillItem{}, AssetValidationError(fmt.Sprintf("金额需为非负十进制数，最多 %d 位小数、含小数共 13 位，退款不能超过实付", scale))
	}
	b.Due = billMoney(due, scale)
	b.Paid = billMoney(paid, scale)
	b.Refund = billMoney(refund, scale)
	return BillItem{BillInput: b, Net: billMoney(paid-refund, scale), amounts: billAmounts{due, paid, refund}}, nil
}

func makeBillReport(items []BillItem) BillReport {
	type sum struct {
		billAmounts
		count int
	}
	totals := map[string]sum{}
	for _, item := range items {
		v := totals[item.Currency]
		v.due += item.amounts.due
		v.paid += item.amounts.paid
		v.refund += item.amounts.refund
		v.count++
		totals[item.Currency] = v
	}
	out := BillReport{Items: items, Totals: []BillTotal{}}
	for code, v := range totals {
		scale, _ := assetCurrency(code)
		out.Totals = append(out.Totals, BillTotal{code, billMoney(v.due, scale), billMoney(v.paid, scale), billMoney(v.refund, scale), billMoney(v.paid-v.refund, scale), v.count})
	}
	sort.Slice(out.Totals, func(i, j int) bool { return out.Totals[i].Currency < out.Totals[j].Currency })
	return out
}

// AssetBills uses the payment due month and the registrar as recorded on each
// invoice, so later asset edits cannot reclassify historical expenses.
func (s *Store) AssetBills(ctx context.Context, month, registrar, code string) (BillReport, error) {
	q := "SELECT id,data_ciphertext,reminded FROM asset_bills WHERE 1=1"
	var args []any
	if month != "" {
		if !assetDay(month + "-01") {
			return BillReport{}, AssetValidationError("请按 YYYY-MM 填写月份")
		}
		q += " AND due_date>=? AND due_date<=?"
		args = append(args, month+"-01", month+"-31")
	}
	if code != "" {
		code = strings.ToUpper(strings.TrimSpace(code))
		if _, ok := assetCurrency(code); !ok {
			return BillReport{}, AssetValidationError("币种无效")
		}
		q += " AND currency=?"
		args = append(args, code)
	}
	registrar = strings.TrimSpace(registrar)
	rows, err := s.DB.QueryContext(ctx, q+" ORDER BY due_date DESC,asset_name,currency,period_start,id", args...)
	if err != nil {
		return BillReport{}, err
	}
	defer rows.Close()
	items := []BillItem{}
	for rows.Next() {
		var id, enc string
		var reminded bool
		var b BillInput
		if err = rows.Scan(&id, &enc, &reminded); err != nil {
			return BillReport{}, err
		}
		if err = s.Decrypt("asset-bill:"+id, enc, &b); err != nil {
			return BillReport{}, err
		}
		if registrar != "" && !strings.EqualFold(b.Registrar, registrar) {
			continue
		}
		if len(items) >= billReportLimit {
			return BillReport{}, ErrAssetLimit
		}
		item, err := normalizeBill(b)
		if err != nil {
			return BillReport{}, err
		}
		item.Reminded = reminded
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		return BillReport{}, err
	}
	return makeBillReport(items), nil
}

// ImportAssetBills validates the entire batch within one transaction. A replay
// with identical cumulative amounts is a no-op, even after a lost response.
func (s *Store) ImportAssetBills(ctx context.Context, inputs []BillInput, commit bool) (BillImport, error) {
	if len(inputs) == 0 || len(inputs) > 500 {
		return BillImport{}, AssetValidationError("每次请导入 1 至 500 条账单")
	}
	release, err := s.LockResources(ctx, []string{AssetLedgerLock})
	if err != nil {
		return BillImport{}, err
	}
	defer release()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return BillImport{}, err
	}
	defer tx.Rollback()
	var result BillImport
	items := []BillItem{}
	seen := map[[4]string]BillInput{}
	for i, raw := range inputs {
		item, err := normalizeBill(raw)
		if err != nil {
			return BillImport{}, AssetValidationError(fmt.Sprintf("第 %d 行，%s", i+1, err))
		}
		key := [4]string{item.Name, item.PeriodStart, item.PeriodEnd, item.Currency}
		if prev, ok := seen[key]; ok {
			if prev != item.BillInput {
				return BillImport{}, ErrConflict
			}
			result.Skipped++
			continue
		}
		seen[key] = item.BillInput
		if err = s.applyAssetBill(ctx, tx, &item, &result, commit); err != nil {
			return BillImport{}, err
		}
		items = append(items, item)
	}
	result.BillReport = makeBillReport(items)
	if commit {
		if err = tx.Commit(); err != nil {
			return BillImport{}, err
		}
	}
	return result, nil
}

func (s *Store) applyAssetBill(ctx context.Context, tx *database.Tx, b *BillItem, result *BillImport, commit bool) error {
	var id, enc string
	err := tx.QueryRowContext(ctx, "SELECT id,data_ciphertext,reminded FROM asset_bills WHERE asset_name=? AND period_start=? AND period_end=? AND currency=? FOR UPDATE", b.Name, b.PeriodStart, b.PeriodEnd, b.Currency).Scan(&id, &enc, &b.Reminded)
	create := errors.Is(err, sql.ErrNoRows)
	if create {
		if b.Version != 0 {
			return ErrConflict
		}
		err = tx.QueryRowContext(ctx, "SELECT data_ciphertext FROM domain_assets WHERE name=?", b.Name).Scan(&enc)
		if errors.Is(err, sql.ErrNoRows) {
			return AssetValidationError("请先登记该注册域的资产资料")
		}
		if err != nil {
			return err
		}
		var asset AssetProfile
		if err = s.Decrypt("asset:"+b.Name, enc, &asset); err != nil {
			return err
		}
		if b.Registrar != asset.Registrar {
			return ErrConflict
		}
		result.Created++
	} else {
		if err != nil {
			return err
		}
		var old BillInput
		if err = s.Decrypt("asset-bill:"+id, enc, &old); err != nil {
			return err
		}
		version := b.Version
		b.Version = old.Version
		if b.BillInput == old {
			result.Skipped++
			return nil
		}
		if version != old.Version || b.Registrar != old.Registrar {
			return ErrConflict
		}
		result.Updated++
	}
	b.Version++
	if !commit {
		return nil
	}
	if create {
		id, err = ID()
		if err != nil {
			return err
		}
	}
	enc, err = s.Encrypt("asset-bill:"+id, b.BillInput)
	if err != nil {
		return err
	}
	// Settled bills keep the requested date for evidence but leave the queue.
	remindOn := b.RemindOn
	if b.amounts.paid >= b.amounts.due {
		remindOn = ""
	}
	if create {
		_, err = tx.ExecContext(ctx, "INSERT INTO asset_bills(id,asset_name,period_start,period_end,currency,due_date,remind_on,version,data_ciphertext,updated_at) VALUES(?,?,?,?,?,?,?,1,?,UTC_TIMESTAMP(6))", id, b.Name, b.PeriodStart, b.PeriodEnd, b.Currency, b.DueDate, remindOn, enc)
		if IsDuplicate(err) {
			return ErrConflict
		}
		return err
	}
	res, err := tx.ExecContext(ctx, "UPDATE asset_bills SET due_date=?,remind_on=?,version=version+1,data_ciphertext=?,updated_at=UTC_TIMESTAMP(6) WHERE id=? AND version=?", b.DueDate, remindOn, enc, id, b.Version-1)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrConflict
	}
	return nil
}

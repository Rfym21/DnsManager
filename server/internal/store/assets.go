package store

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/currency"
)

const (
	// AssetLedgerLock coordinates bill imports, corrections and the reminder scheduler.
	AssetLedgerLock      = "asset-ledger"
	assetReminderSetting = "internal:asset_reminders"
)

func init() {
	registerApplicationTable(1801, "domain_assets", []string{"name"}, map[string]string{"data_ciphertext": "asset"})
	registerApplicationTable(1802, "asset_bills", []string{"id"}, map[string]string{"data_ciphertext": "asset-bill"})
}

// AssetsEnabled allows operators to disable the ledger and its scheduler independently of DNS.
func AssetsEnabled() bool { return os.Getenv("DNSMGR_DISABLE_ASSETS") != "1" }

// AssetValidationError is a safe, user-facing validation error without submitted values.
type AssetValidationError string

func (e AssetValidationError) Error() string { return string(e) }

// AssetProfile holds manually verified metadata, independent of DNS account permissions.
type AssetProfile struct {
	Name      string `json:"name"`
	Registrar string `json:"registrar"`
	Owner     string `json:"owner"`
	ExpiresOn string `json:"expires_on"`
	Renewal   string `json:"renewal"`
	Currency  string `json:"currency"`
	Version   int64  `json:"version"`
}

// AssetSource is the local hosting evidence for a registrable domain.
type AssetSource struct {
	DomainID  string `json:"domain_id"`
	Account   string `json:"account"`
	Provider  string `json:"provider"`
	Zone      string `json:"zone"`
	ExpiresOn string `json:"expires_on"`
	Active    bool   `json:"active"`
}

// AssetItem distinguishes current DNS observations and the original saved sources.
type AssetItem struct {
	AssetProfile
	Sources  []AssetSource `json:"sources"`
	Observed []AssetSource `json:"observed"`
}

// Billing follows registry boundaries. A private hosting suffix such as a
// tenant platform is not itself a registry, even if listed in the private PSL.
func assetRoot(name string) (ascii, root string) {
	ascii, err := idna.Lookup.ToASCII(strings.TrimSpace(name))
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	if err != nil || len(ascii) > 253 || !strings.Contains(ascii, ".") {
		return "", ""
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return "", ""
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", ""
		}
	}
	candidate := ascii
	for {
		suffix, icann := publicsuffix.PublicSuffix(candidate)
		if icann || !strings.Contains(suffix, ".") {
			root, err = publicsuffix.EffectiveTLDPlusOne(candidate)
			if err != nil {
				return "", ""
			}
			return ascii, root
		}
		_, candidate, _ = strings.Cut(suffix, ".")
		if !strings.Contains(candidate, ".") {
			return ascii, suffix
		}
		// Restore the label above the ICANN suffix if trimming a private rule
		// exposed a multi-label registry (for example a co.uk platform).
		if base, isICANN := publicsuffix.PublicSuffix(candidate); isICANN && base == candidate {
			return ascii, suffix
		}
	}
}

func assetText(s string) bool {
	return s != "" && len(s) <= 255 && strings.IndexFunc(s, unicode.IsControl) < 0
}
func assetDay(s string) bool {
	d, err := time.Parse(time.DateOnly, s)
	return err == nil && d.Year() >= 1
}
func assetCurrency(code string) (int, bool) {
	u, err := currency.ParseISO(code)
	if err != nil || u.String() == "XXX" || u.String() != code {
		return 0, false
	}
	scale, _ := currency.Standard.Rounding(u)
	return scale, true
}

func (s *Store) assetSources(ctx context.Context) (map[string][]AssetSource, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT d.id,a.name,a.provider,d.ascii_name,d.expires_at FROM domains d JOIN provider_accounts a ON d.account_id=a.id ORDER BY d.ascii_name,d.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string][]AssetSource{}
	for rows.Next() {
		v := AssetSource{Active: true}
		var expires sql.NullTime
		if err = rows.Scan(&v.DomainID, &v.Account, &v.Provider, &v.Zone, &expires); err != nil {
			return nil, err
		}
		_, root := assetRoot(v.Zone)
		if root == "" {
			continue
		}
		if expires.Valid {
			v.ExpiresOn = expires.Time.UTC().Format(time.DateOnly)
		}
		result[root] = append(result[root], v)
	}
	return result, rows.Err()
}

// Assets previews known registrable domains without creating billing records.
func (s *Store) Assets(ctx context.Context) ([]AssetItem, error) {
	sources, err := s.assetSources(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT name,data_ciphertext FROM domain_assets")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []AssetItem{}
	for rows.Next() {
		var name, ciphertext string
		if err = rows.Scan(&name, &ciphertext); err != nil {
			return nil, err
		}
		var item AssetItem
		if err = s.Decrypt("asset:"+name, ciphertext, &item); err != nil {
			return nil, err
		}
		item.Sources = append([]AssetSource{}, sources[name]...)
		current := map[string]bool{}
		for _, v := range item.Sources {
			current[v.DomainID] = true
		}
		for i := range item.Observed {
			item.Observed[i].Active = current[item.Observed[i].DomainID]
		}
		result = append(result, item)
		delete(sources, name)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for root, hosts := range sources {
		item := AssetItem{AssetProfile: AssetProfile{Name: root, Renewal: "manual"}, Sources: hosts, Observed: []AssetSource{}}
		// Do not invent a date if accounts disagree.
		for _, host := range hosts {
			if host.ExpiresOn == "" {
				continue
			}
			if item.ExpiresOn != "" && item.ExpiresOn != host.ExpiresOn {
				item.ExpiresOn = ""
				break
			}
			item.ExpiresOn = host.ExpiresOn
		}
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

// SaveAsset persists an explicit correction and retains first-seen host details
// even after the DNS account or hosted zone has been removed.
func (s *Store) SaveAsset(ctx context.Context, p AssetProfile) error {
	ascii, root := assetRoot(p.Name)
	if root == "" || ascii != root {
		return AssetValidationError("请填写可注册的根域名，不能单独登记子域")
	}
	p.Name = root
	p.Registrar = strings.TrimSpace(p.Registrar)
	p.Owner = strings.TrimSpace(p.Owner)
	p.Currency = strings.ToUpper(strings.TrimSpace(p.Currency))
	if !assetText(p.Registrar) || !assetText(p.Owner) || p.Version < 0 {
		return AssetValidationError("请核对注册商、负责人和资产版本")
	}
	if p.ExpiresOn != "" && !assetDay(p.ExpiresOn) {
		return AssetValidationError("资产到期日无效")
	}
	if _, ok := assetCurrency(p.Currency); !ok {
		return AssetValidationError("请填写有效的三位 ISO 货币代码")
	}
	if p.Renewal != "manual" && p.Renewal != "automatic" && p.Renewal != "none" {
		return AssetValidationError("请选择续费方式")
	}
	release, err := s.LockResources(ctx, []string{AssetLedgerLock, "resource-catalog"})
	if err != nil {
		return err
	}
	defer release()
	sources, err := s.assetSources(ctx)
	if err != nil {
		return err
	}
	item := AssetItem{Observed: []AssetSource{}}
	if p.Version != 0 {
		var enc string
		err = s.DB.QueryRowContext(ctx, "SELECT data_ciphertext FROM domain_assets WHERE name=? AND version=?", p.Name, p.Version).Scan(&enc)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if err = s.Decrypt("asset:"+root, enc, &item); err != nil {
			return err
		}
	}
	item.AssetProfile = p
	item.Version++
	known := map[string]bool{}
	for _, v := range item.Observed {
		known[v.DomainID] = true
	}
	for _, v := range sources[root] {
		if !known[v.DomainID] {
			item.Observed = append(item.Observed, v)
		}
	}
	enc, err := s.Encrypt("asset:"+root, item)
	if err != nil {
		return err
	}
	if p.Version == 0 {
		_, err = s.DB.ExecContext(ctx, "INSERT INTO domain_assets(name,version,data_ciphertext,updated_at) VALUES(?,1,?,UTC_TIMESTAMP(6))", root, enc)
		if IsDuplicate(err) {
			return ErrConflict
		}
		return err
	}
	res, err := s.DB.ExecContext(ctx, "UPDATE domain_assets SET version=version+1,data_ciphertext=?,updated_at=UTC_TIMESTAMP(6) WHERE name=? AND version=?", enc, root, p.Version)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrConflict
	}
	return nil
}

// AssetRemindersEnabled is opt-in and separate from ordinary DNS expiry notices.
func (s *Store) AssetRemindersEnabled(ctx context.Context) (bool, error) {
	var enabled bool
	err := s.Setting(ctx, assetReminderSetting, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return enabled, err
}

// SetAssetReminders freezes new notifications without changing the ledger.
func (s *Store) SetAssetReminders(ctx context.Context, enabled bool) error {
	release, err := s.LockResources(ctx, []string{AssetLedgerLock})
	if err != nil {
		return err
	}
	defer release()
	return s.SaveSetting(ctx, assetReminderSetting, enabled)
}

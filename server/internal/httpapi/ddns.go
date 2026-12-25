package httpapi

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/go-chi/chi/v5"
)

func init() {
	registerFeatureRoutes(func(a *API, r chi.Router) {
		r.Get("/domains/{id}/ddns-tokens", a.listDDNSTokens)
		r.Post("/domains/{id}/ddns-tokens", a.createDDNSToken)
		r.Post("/domains/{id}/ddns-tokens/{device}/rotate", a.rotateDDNSToken)
		r.Delete("/domains/{id}/ddns-tokens/{device}", a.revokeDDNSToken)
	})
	registerPublicRoutes(func(a *API, r chi.Router) {
		r.Group(func(r chi.Router) {
			limiter := &ddnsLimiter{}
			r.Use(limiter.guard)
			r.Get("/ddns/update", a.ddnsUpdate)
		})
	})
}

// DDNSCreateRequest identifies the exact A or AAAA record selected in the UI.
type DDNSCreateRequest struct {
	Label    string `json:"label"`
	RecordID string `json:"record_id"`
	Hostname string `json:"hostname"`
	Type     string `json:"type"`
	Days     int    `json:"expires_in_days"`
}

// DDNSIssued contains the only plaintext copy returned to the issuer.
type DDNSIssued struct {
	Item  store.DDNSToken `json:"item"`
	Token string          `json:"token"`
}

// DDNSList exposes only device metadata and the site's availability.
type DDNSList struct {
	Enabled   bool              `json:"enabled"`
	Supported bool              `json:"supported"`
	Items     []store.DDNSToken `json:"items"`
}

var ddnsRecordID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,128}$")

// Content-derived IDs, whole-zone writes and providers with no reliable
// single-record identity cannot safely survive delete/recreate.
func ddnsSupported(provider string) bool {
	switch provider {
	case "cloudflare", "aliyun", "dnspod", "huawei", "baidu", "jdcloud":
		return true
	}
	return false
}

func (a *API) ddnsSession(w http.ResponseWriter, r *http.Request) (store.Domain, bool) {
	p := principal(r)
	id := chi.URLParam(r, "id")
	if p.Token || p.DomainID != "" || p.SessionHash == "" {
		a.fail(w, r, 403, "forbidden", "请使用本人账户登录以管理 DDNS 设备")
		return store.Domain{}, false
	}
	access, err := a.Store.RecordAccess(r.Context(), p, id)
	if err != nil {
		a.internal(w, r, err)
		return store.Domain{}, false
	}
	if !access.Can("dns:read") {
		a.internal(w, r, store.ErrForbidden)
		return store.Domain{}, false
	}
	d, err := a.Store.Domain(r.Context(), id)
	if err != nil {
		a.internal(w, r, err)
		return d, false
	}
	return d, true
}

func (a *API) listDDNSTokens(w http.ResponseWriter, r *http.Request) {
	d, ok := a.ddnsSession(w, r)
	if !ok {
		return
	}
	p := principal(r)
	list, err := a.Store.DDNSTokens(r.Context(), p, d.ID)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	_, enabled := ddnsConfig()
	out := DDNSList{Enabled: enabled, Supported: ddnsSupported(d.Provider), Items: []store.DDNSToken{}}
	for _, item := range list {
		allowed, err := a.Store.CanRecord(r.Context(), p, d.ID, item.Hostname, item.Type, "read")
		if err != nil {
			a.internal(w, r, err)
			return
		}
		if allowed {
			out.Items = append(out.Items, item)
		}
	}
	send(w, 200, out)
}

func (a *API) createDDNSToken(w http.ResponseWriter, r *http.Request) {
	d, ok := a.ddnsSession(w, r)
	if !ok {
		return
	}
	var in DDNSCreateRequest
	if !a.decode(w, r, &in) {
		return
	}
	in.Label = strings.TrimSpace(in.Label)
	host, err := dns.CanonicalName(in.Hostname)
	if err != nil || !ddnsInZone(host, d.ASCIIName) || !ddnsRecordID.MatchString(in.RecordID) || !ddnsType(in.Type) || in.Days < 1 || in.Days > 365 || in.Label == "" || utf8.RuneCountInString(in.Label) > 80 || strings.IndexFunc(in.Label, unicode.IsControl) >= 0 || ddnsSecret.MatchString(in.Label) {
		a.fail(w, r, 422, "invalid_device", "请选择域名下的单条 A 或 AAAA 记录，并填写设备名和 1 至 365 天的有效期")
		return
	}
	item := store.DDNSToken{Label: in.Label, UserID: principal(r).User.ID, DomainID: d.ID, AccountID: d.AccountID, Provider: d.Provider, ProviderDomainID: d.ProviderDomainID, RecordID: in.RecordID, Hostname: host, Type: in.Type, ExpiresAt: time.Now().UTC().AddDate(0, 0, in.Days).Truncate(time.Microsecond)}
	a.issueDDNS(w, r, d, item)
}

func (a *API) rotateDDNSToken(w http.ResponseWriter, r *http.Request) {
	d, ok := a.ddnsSession(w, r)
	if !ok {
		return
	}
	var empty struct{}
	if !a.decode(w, r, &empty) {
		return
	}
	item, err := a.Store.DDNSDevice(r.Context(), d.ID, chi.URLParam(r, "device"))
	if err != nil || item.UserID != principal(r).User.ID {
		a.internal(w, r, store.ErrForbidden)
		return
	}
	if item.RevokedAt != nil || !item.ExpiresAt.After(time.Now()) {
		a.internal(w, r, store.ErrConflict)
		return
	}
	a.issueDDNS(w, r, d, item)
}

func (a *API) issueDDNS(w http.ResponseWriter, r *http.Request, d store.Domain, item store.DDNSToken) {
	if _, enabled := ddnsConfig(); !enabled {
		a.fail(w, r, 503, "ddns_disabled", "本站尚未启用 DDNS 更新")
		return
	}
	if !ddnsSupported(d.Provider) {
		a.fail(w, r, 422, "unsupported_provider", "此平台暂不支持安全绑定单条记录")
		return
	}
	ctx := r.Context()
	// serializeMutation already holds the account lock on all management writes.
	var release func()
	var err error
	if p := principal(r); p.User.Federated() {
		var deadline time.Time
		deadline, release, err = a.externalTokenDeadline(ctx, p)
		if deadline.Before(item.ExpiresAt) {
			item.ExpiresAt = deadline
		}
	} else {
		release, err = a.Store.LockResources(ctx, []string{"user-grants:" + item.UserID})
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	defer release()
	_, _, err = a.ddnsRecord(ctx, d, item)
	if errors.Is(err, store.ErrForbidden) {
		a.internal(w, r, err)
		return
	}
	if err != nil {
		a.fail(w, r, 422, "invalid_record", "无法核对单条记录，请检查权限和平台连接后再试")
		return
	}
	if !item.ExpiresAt.After(time.Now()) || !a.ddnsAllowed(ctx, item) {
		a.internal(w, r, store.ErrForbidden)
		return
	}
	status, action := 201, "ddns.issue"
	if item.ID != "" {
		status, action = 200, "ddns.rotate"
	}
	item, secret, err := a.Store.IssueDDNS(ctx, item)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	if err = a.ddnsAudit(ctx, item.UserID, item, action); err != nil {
		_ = a.Store.RevokeDDNS(ctx, item.ID)
		a.internal(w, r, err)
		return
	}
	send(w, status, DDNSIssued{Item: item, Token: secret})
}

func (a *API) revokeDDNSToken(w http.ResponseWriter, r *http.Request) {
	d, ok := a.ddnsSession(w, r)
	if !ok {
		return
	}
	ctx, p := r.Context(), principal(r)
	item, err := a.Store.DDNSDevice(ctx, d.ID, chi.URLParam(r, "device"))
	if err != nil || (!p.Admin() && item.UserID != p.User.ID) {
		a.internal(w, r, store.ErrForbidden)
		return
	}
	if err = a.Store.RevokeDDNS(ctx, item.ID); err == nil {
		err = a.ddnsAudit(ctx, p.User.ID, item, "ddns.revoke")
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	send(w, 200, map[string]bool{"ok": true})
}

func (a *API) ddnsAudit(ctx context.Context, actor string, item store.DDNSToken, action string) error {
	// Do not include caller-controlled request IDs, query strings or IP addresses.
	return a.Store.Audit(ctx, actor, action, "ddns_device", item.ID, item.DomainID, "", map[string]string{"hostname": item.Hostname, "type": item.Type, "record_id": item.RecordID})
}

func ddnsType(kind string) bool { return kind == "A" || kind == "AAAA" }
func ddnsInZone(hostname, zone string) bool {
	return hostname == zone || strings.HasSuffix(hostname, "."+zone)
}

func ddnsMatches(row dns.Record, d store.Domain, item store.DDNSToken) bool {
	if row.ID != item.RecordID || row.Name == "" || row.Type != item.Type || len(row.Values) > 1 || len(row.Values) == 1 && row.Value != row.Values[0] {
		return false
	}
	host, err := dns.CanonicalRecordHost(row.Name, d.ASCIIName)
	return err == nil && host == item.Hostname
}

func (a *API) ddnsAllowed(ctx context.Context, item store.DDNSToken) bool {
	u, err := a.Store.User(ctx, item.UserID)
	if err != nil || !u.Enabled {
		return false
	}
	access, err := a.Store.RecordAccess(ctx, store.Principal{User: u}, item.DomainID)
	return err == nil && access.Allows(item.Hostname, item.Type, "read") && access.Allows(item.Hostname, item.Type, "update")
}

func (a *API) ddnsRecord(ctx context.Context, d store.Domain, item store.DDNSToken) (dns.Provider, dns.Record, error) {
	if d.ID != item.DomainID || d.AccountID != item.AccountID || d.Provider != item.Provider || d.ProviderDomainID != item.ProviderDomainID || !ddnsInZone(item.Hostname, d.ASCIIName) || !ddnsSupported(d.Provider) || !ddnsType(item.Type) || !ddnsRecordID.MatchString(item.RecordID) || !a.ddnsAllowed(ctx, item) {
		return nil, dns.Record{}, store.ErrForbidden
	}
	account, err := a.Store.Account(ctx, d.AccountID)
	if err != nil {
		return nil, dns.Record{}, err
	}
	provider, err := a.DNSFactory(account.Provider, account.Config, d.ProviderDomainID, d.ASCIIName)
	if err != nil {
		return nil, dns.Record{}, err
	}
	// Aliyun detail reads and updates take an account-wide record ID without
	// the zone. Prove membership independently before looking up that ID.
	if d.Provider == "aliyun" {
		name := strings.TrimSuffix(item.Hostname, "."+d.ASCIIName)
		if name == d.ASCIIName {
			name = "@"
		}
		page, err := provider.ListRecords(ctx, dns.ListOptions{Page: 1, PageSize: 100, Name: name, Type: item.Type})
		if err != nil {
			return nil, dns.Record{}, err
		}
		found := false
		for _, row := range page.Rows {
			if ddnsMatches(row, d, item) {
				found = true
				break
			}
		}
		if !found {
			return nil, dns.Record{}, store.ErrForbidden
		}
	}
	row, err := provider.GetRecord(ctx, item.RecordID)
	if err != nil {
		return nil, dns.Record{}, err
	}
	if !ddnsMatches(row, d, item) {
		return nil, dns.Record{}, store.ErrForbidden
	}
	return provider, row, nil
}

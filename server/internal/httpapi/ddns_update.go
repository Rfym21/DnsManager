package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

var ddnsSecret = regexp.MustCompile("ddns_[0-9a-f]{64}")
var ddnsCarrierNetwork = netip.MustParsePrefix("100.64.0.0/10")

func ddnsConfig() ([]netip.Prefix, bool) {
	if os.Getenv("DDNS_ENABLED") != "true" {
		return nil, false
	}
	raw := strings.TrimSpace(os.Getenv("DDNS_TRUSTED_PROXIES"))
	if raw == "" {
		return nil, true
	}
	var trusted []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		prefix, err := netip.ParsePrefix(part)
		if err != nil {
			ip, err := netip.ParseAddr(part)
			if err != nil || ip.Zone() != "" {
				return nil, false
			}
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		if prefix.Bits() == 0 || prefix.Addr().Is4In6() || prefix.Addr().IsUnspecified() || prefix != prefix.Masked() {
			return nil, false
		}
		trusted = append(trusted, prefix)
	}
	return trusted, true
}

// Only a single trusted last hop that overwrites X-Forwarded-For is supported.
// Reject ambiguous chains and conflicting forwarding conventions even with an
// explicit IP so they cannot bypass the source limiter.
func ddnsSource(r *http.Request, trusted []netip.Prefix) (netip.Addr, bool) {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || remote.Addr().Zone() != "" {
		return netip.Addr{}, false
	}
	peer := remote.Addr().Unmap()
	for _, name := range []string{"Forwarded", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP"} {
		if len(r.Header.Values(name)) > 0 {
			return netip.Addr{}, false
		}
	}
	chain := r.Header.Values("X-Forwarded-For")
	for _, prefix := range trusted {
		if !prefix.Contains(peer) {
			continue
		}
		if len(chain) != 1 {
			return netip.Addr{}, false
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(chain[0]))
		return ip, err == nil && ip.Zone() == "" && !ip.Is4In6()
	}
	return peer, len(chain) == 0
}

type ddnsLimiter struct {
	mu       sync.Mutex
	minute   int64
	requests map[netip.Addr]int
}

func (l *ddnsLimiter) allow(source netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	minute := time.Now().Unix() / 60
	if l.requests == nil || l.minute != minute {
		l.minute = minute
		l.requests = make(map[netip.Addr]int)
	}
	n := l.requests[source]
	if n >= 60 || n == 0 && len(l.requests) >= 16384 {
		return false
	}
	l.requests[source] = n + 1
	return true
}

func ddnsKO(w http.ResponseWriter, status int) {
	if status == 429 {
		w.Header().Set("Retry-After", "60")
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "KO")
}

type ddnsRequest struct {
	hostname, secret string
	address          netip.Addr
	verbose          bool
}
type ddnsKey struct{}

func (l *ddnsLimiter) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		raw := r.URL.RawQuery
		r.URL.RawQuery = ""
		r.RequestURI = r.URL.Path
		trusted, enabled := ddnsConfig()
		if !enabled {
			ddnsKO(w, 503)
			return
		}
		source, ok := ddnsSource(r, trusted)
		if !ok {
			ddnsKO(w, 400)
			return
		}
		if !l.allow(source) {
			ddnsKO(w, 429)
			return
		}
		in, ok := parseDDNS(raw, source)
		if !ok || r.ContentLength != 0 || r.Header.Get("Authorization") != "" {
			ddnsKO(w, 400)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ddnsKey{}, in)))
	})
}

func parseDDNS(raw string, source netip.Addr) (ddnsRequest, bool) {
	var in ddnsRequest
	if len(raw) > 2048 {
		return in, false
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return in, false
	}
	for name, entries := range values {
		if len(entries) != 1 {
			return in, false
		}
		switch name {
		case "domains", "token", "ip", "ipv6":
		case "verbose":
			if entries[0] != "true" && entries[0] != "false" {
				return in, false
			}
		case "clear":
			if entries[0] != "false" {
				return in, false
			}
		default:
			return in, false
		}
	}
	in.secret = values.Get("token")
	in.hostname, err = dns.CanonicalName(values.Get("domains"))
	if err != nil || len(in.secret) != 69 || !ddnsSecret.MatchString(in.secret) {
		return in, false
	}
	in.verbose = values.Get("verbose") == "true"
	v4, v6 := values.Get("ip"), values.Get("ipv6")
	switch {
	case v4 != "" && v6 != "":
		return in, false
	case v4 != "":
		in.address, err = netip.ParseAddr(v4)
		if err != nil || !in.address.Is4() {
			return in, false
		}
	case v6 != "":
		in.address, err = netip.ParseAddr(v6)
		if err != nil || !in.address.Is6() {
			return in, false
		}
	default:
		in.address = source
	}
	ip := in.address
	return in, ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ddnsCarrierNetwork.Contains(ip)
}

func (a *API) ddnsUpdate(w http.ResponseWriter, r *http.Request) {
	in := r.Context().Value(ddnsKey{}).(ddnsRequest)
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	item, err := a.Store.ActiveDDNS(ctx, in.secret)
	if err != nil {
		ddnsKO(w, 403)
		return
	}
	if item.Hostname != in.hostname || (item.Type == "A") != in.address.Is4() {
		_ = a.ddnsAudit(ctx, item.UserID, item, "ddns.denied")
		ddnsKO(w, 403)
		return
	}
	release, err := a.Store.LockResources(ctx, []string{"dns-account:" + item.AccountID, "user-grants:" + item.UserID})
	if err != nil {
		ddnsKO(w, 409)
		return
	}
	defer release()
	item, err = a.Store.ActiveDDNS(ctx, in.secret)
	if err != nil {
		ddnsKO(w, 403)
		return
	}
	allowed, err := a.Store.ConsumeDDNS(ctx, item.ID, in.secret)
	if err != nil {
		ddnsKO(w, 503)
		return
	}
	if !allowed {
		ddnsKO(w, 429)
		return
	}
	d, err := a.Store.Domain(ctx, item.DomainID)
	if err != nil {
		ddnsKO(w, 403)
		return
	}
	provider, row, err := a.ddnsRecord(ctx, d, item)
	if err != nil {
		if errors.Is(err, store.ErrForbidden) || errors.Is(err, dns.ErrNotFound) {
			_ = a.ddnsAudit(ctx, item.UserID, item, "ddns.denied")
			ddnsKO(w, 403)
		} else {
			ddnsKO(w, 502)
		}
		return
	}
	current, err := netip.ParseAddr(row.Value)
	if err != nil {
		ddnsKO(w, 409)
		return
	}
	changed := current != in.address
	if changed {
		row.Version = dns.RecordVersion(row)
		row.Value = in.address.String()
		if len(row.Values) == 1 {
			row.Values = []string{row.Value}
		}
		if err = a.ddnsAudit(ctx, item.UserID, item, "ddns.update.request"); err != nil {
			ddnsKO(w, 503)
			return
		}
		// A slow lookup can outlive the device. Recheck at the write boundary.
		if _, err = a.Store.ActiveDDNS(ctx, in.secret); err != nil || !a.ddnsAllowed(ctx, item) {
			ddnsKO(w, 403)
			return
		}
		written, err := provider.UpdateRecord(ctx, item.RecordID, row)
		if err != nil || !ddnsMatches(written, d, item) {
			_ = a.ddnsAudit(ctx, item.UserID, item, "ddns.update.failed")
			if errors.Is(err, dns.ErrConflict) {
				ddnsKO(w, 409)
			} else {
				ddnsKO(w, 502)
			}
			return
		}
	}
	state, action := "NOCHANGE", "ddns.unchanged"
	if changed {
		state, action = "UPDATED", "ddns.updated"
	}
	if err = a.ddnsAudit(ctx, item.UserID, item, action); err != nil {
		ddnsKO(w, 503)
		return
	}
	result := "OK"
	if in.verbose {
		var v4, v6 string
		if in.address.Is4() {
			v4 = in.address.String()
		} else {
			v6 = in.address.String()
		}
		result += "\n" + v4 + "\n" + v6 + "\n" + state
	}
	_, _ = io.WriteString(w, result)
}

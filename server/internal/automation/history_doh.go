package automation

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
	mdns "github.com/miekg/dns"
)

// The resolver target is fixed in production. Neither the provider nor the
// snapshot request can choose an HTTP destination or a redirect target.
type historyResolver struct {
	client   *http.Client
	endpoint string
}

func (h historyResolver) observe(ctx context.Context, g zoneplan.DiffGroup, age time.Duration) string {
	if g.Line != "default" && g.Line != "" || g.Route != "" || strings.HasPrefix(g.Name, "*.") {
		return "expected"
	}
	var ttl int
	for _, records := range [][]dns.Record{g.Source, g.Target} {
		for _, rr := range records {
			if rr.Proxied || rr.Weight != nil || !rr.Enabled {
				return "expected"
			}
			ttl = max(ttl, rr.TTL)
		}
	}
	kind := mdns.StringToType[g.Type]
	switch kind {
	case mdns.TypeA, mdns.TypeAAAA, mdns.TypeCNAME, mdns.TypeMX, mdns.TypeNS, mdns.TypeTXT:
	default:
		return "unchecked"
	}
	if _, ok := mdns.IsDomainName(g.Name); !ok {
		return "unchecked"
	}
	actual, ok := h.lookup(ctx, g.Name, kind)
	if !ok {
		return "error"
	}
	expected := historyValues(g.Target)
	if slices.Equal(actual, expected) {
		return "matched"
	}
	// An unrelated response is a discrepancy even inside the propagation window.
	// Only a cached pre-change set (including an old NODATA) supports 'pending'.
	if ttl > 1 && age < time.Duration(min(ttl, 604800))*time.Second && slices.Equal(actual, historyValues(g.Source)) {
		return "pending"
	}
	return "mismatch"
}

func historyValues(records []dns.Record) []string {
	values := []string{}
	for _, rr := range records {
		all := rr.Values
		if len(all) == 0 {
			all = []string{rr.Value}
		}
		for _, value := range all {
			switch strings.ToUpper(rr.Type) {
			case "A", "AAAA":
				if addr, e := netip.ParseAddr(value); e == nil {
					value = addr.String()
				}
			case "MX":
				if rr.Priority != nil {
					value = strconv.Itoa(*rr.Priority) + " " + value
				}
				value = strings.Join(strings.Fields(value), " ")
				fallthrough
			case "CNAME", "NS":
				value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
			}
			values = append(values, value)
		}
	}
	slices.Sort(values)
	return slices.Compact(values)
}

func (h historyResolver) lookup(ctx context.Context, name string, kind uint16) ([]string, bool) {
	if h.endpoint == "" {
		h.endpoint = "https://dns.google/dns-query"
	}
	if h.client == nil {
		h.client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	msg := new(mdns.Msg).SetQuestion(mdns.Fqdn(name), kind)
	raw, err := msg.Pack()
	if err != nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, false
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")
	res, err := h.client.Do(req)
	if err != nil {
		return nil, false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, false
	}
	raw, err = io.ReadAll(io.LimitReader(res.Body, 65536))
	if err != nil || len(raw) > 65535 {
		return nil, false
	}
	reply := new(mdns.Msg)
	if reply.Unpack(raw) != nil || !reply.Response || reply.Truncated || reply.Id != msg.Id || reply.Opcode != msg.Opcode || len(reply.Question) != 1 || reply.Question[0].Qtype != kind || reply.Question[0].Qclass != mdns.ClassINET || !strings.EqualFold(reply.Question[0].Name, msg.Question[0].Name) || reply.Rcode != mdns.RcodeSuccess && reply.Rcode != mdns.RcodeNameError {
		return nil, false
	}
	records := []dns.Record{}
	for _, rr := range reply.Answer {
		header := rr.Header()
		if header.Class != mdns.ClassINET || header.Rrtype != kind || !strings.EqualFold(header.Name, msg.Question[0].Name) {
			continue
		}
		var value string
		switch r := rr.(type) {
		case *mdns.A:
			value = r.A.String()
		case *mdns.AAAA:
			value = r.AAAA.String()
		case *mdns.MX:
			value = strconv.Itoa(int(r.Preference)) + " " + r.Mx
		case *mdns.NS:
			value = r.Ns
		case *mdns.CNAME:
			value = r.Target
		case *mdns.TXT:
			value = strings.Join(r.Txt, "")
		default:
			return nil, false
		}
		records = append(records, dns.Record{Type: mdns.TypeToString[kind], Value: value})
	}
	return historyValues(records), true
}

func historyProxied(group zoneplan.DiffGroup) bool {
	for _, records := range [][]dns.Record{group.Source, group.Target} {
		for _, record := range records {
			if record.Line == "1" {
				return true
			}
		}
	}
	return false
}

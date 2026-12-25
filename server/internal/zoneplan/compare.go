// Package zoneplan captures whole DNS zones and compares their record groups.
// It does not perform mutations or grant access to a zone.
package zoneplan

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

// DiffGroup retains all provider rows, including duplicate values. Raw rows
// belong in encrypted storage or an authorized view, never in a job result.
type DiffGroup struct {
	Key     string       `json:"key"`
	Name    string       `json:"name"`
	Type    string       `json:"type"`
	Line    string       `json:"line"`
	Route   string       `json:"route"`
	Kind    string       `json:"kind"`
	Reasons []string     `json:"reasons"`
	Source  []dns.Record `json:"source"`
	Target  []dns.Record `json:"target"`
}

var errInvalid = errors.New("DNS 记录或区域标识无效")

type groupID struct{ name, typ, line, route string }

func (id groupID) key() string {
	data, _ := json.Marshal([4]string{id.name, id.typ, id.line, id.route})
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// GroupKey identifies an owner/type/line/routing-policy tuple in a zone.
func GroupKey(record dns.Record, zone, provider string) (string, error) {
	zone, err := dns.CanonicalName(zone)
	if err != nil {
		return "", errInvalid
	}
	id, err := identify(record, zone, provider)
	if err != nil {
		return "", err
	}
	return id.key(), nil
}

func identify(r dns.Record, zone, provider string) (groupID, error) {
	name, err := CanonicalOwner(r.Name, zone)
	if err != nil {
		return groupID{}, err
	}
	typ := strings.ToUpper(strings.TrimSpace(r.Type))
	if typ == "" {
		return groupID{}, errInvalid
	}
	line := r.Line
	if line == "" || line == "默认" || line == "default_view" && provider == "huawei" || line == "0" && (provider == "cloudflare" || provider == "dnspod") || line == "1" && provider == "cloudflare" {
		line = "default"
	}
	var route string
	if len(r.Metadata) > 0 {
		var attributes map[string]json.RawMessage
		if json.Unmarshal(r.Metadata, &attributes) != nil {
			return groupID{}, errInvalid
		}
		policy := map[string]json.RawMessage{}
		for key, value := range attributes {
			field := strings.ToLower(strings.ReplaceAll(key, "_", ""))
			switch field {
			case "setidentifier", "route", "routeid", "routingpolicy", "routingpolicyid", "policyid", "geolocation", "region", "failover", "mode":
				if string(value) != "null" && string(value) != `""` {
					policy[field] = value
				}
			}
		}
		if len(policy) > 0 {
			b, _ := json.Marshal(policy)
			h := sha256.Sum256(b)
			route = hex.EncodeToString(h[:])
		}
	}
	return groupID{name, typ, line, route}, nil
}

// Flatten only for comparison. Every value carries its own MX preference,
// enabled and proxy flags, TTL scope and weight, independent of row ordering.
type member struct {
	value, ttlScope       string
	ttl, priority, weight int
	enabled, proxy        bool
}

func proxy(r dns.Record, provider string) bool {
	return r.Proxied || provider == "cloudflare" && r.Line == "1"
}
func members(r dns.Record, typ string, provider dns.Descriptor) ([]member, error) {
	base := member{ttlScope: "record", ttl: r.TTL, priority: -1, weight: -1, enabled: r.Enabled, proxy: proxy(r, provider.ID)}
	if provider.Capabilities.ZoneTTL {
		base.ttlScope = "zone"
	} else if provider.ID == "cloudflare" && r.TTL == 1 {
		base.ttlScope = "auto"
	}
	if r.Priority != nil {
		base.priority = *r.Priority
	}
	if r.Weight != nil {
		base.weight = *r.Weight
	}
	values := r.Values
	if len(values) == 0 {
		values = []string{r.Value}
	}
	var meta struct {
		Records []string `json:"records"`
	}
	if typ == "MX" && provider.ID == "huawei" && len(r.Metadata) > 0 {
		if json.Unmarshal(r.Metadata, &meta) != nil || len(meta.Records) > 0 && len(meta.Records) != len(values) {
			return nil, errInvalid
		}
	}
	result := make([]member, 0, len(values))
	for i, value := range values {
		m := base
		m.value = value
		switch typ {
		case "A", "AAAA":
			if ip, err := netip.ParseAddr(value); err == nil {
				m.value = ip.String()
			}
		case "CNAME", "NS", "PTR", "ALIAS", "DNAME", "MX":
			if name, err := dns.CanonicalName(value); err == nil {
				m.value = name
			}
			if len(meta.Records) > 0 {
				parts := strings.Fields(meta.Records[i])
				if len(parts) != 2 {
					return nil, errInvalid
				}
				n, err := strconv.ParseUint(parts[0], 10, 16)
				if err != nil {
					return nil, errInvalid
				}
				name, err := dns.CanonicalName(parts[1])
				if err != nil || name != m.value {
					return nil, errInvalid
				}
				m.priority = int(n)
			}
		case "SRV":
			fields := strings.Fields(value)
			if len(fields) == 4 {
				if name, err := dns.CanonicalName(fields[3]); err == nil {
					fields[3] = name
					m.value = strings.Join(fields, " ")
				}
			}
		}
		result = append(result, m)
	}
	return result, nil
}

func descriptors(source, target Snapshot) (dns.Descriptor, dns.Descriptor, string, error) {
	a, ok := dns.Lookup(source.Provider)
	b, known := dns.Lookup(target.Provider)
	zone, err := dns.CanonicalName(source.Zone)
	other, e := dns.CanonicalName(target.Zone)
	if !ok || !known || err != nil || e != nil || zone != other || source.Status != "" && source.Status != "complete" || target.Status != "" && target.Status != "complete" {
		return a, b, "", errInvalid
	}
	return a, b, zone, nil
}

func restrictions(id groupID, r dns.Record, a, b dns.Descriptor) []string {
	reasons := []string{}
	if a.ID != b.ID && id.line != "default" {
		reasons = append(reasons, "非默认线路无法跨平台映射")
	}
	if id.route != "" {
		reasons = append(reasons, "记录包含需手动核对的路由策略")
	}
	if proxy(r, a.ID) && b.ID != "cloudflare" {
		reasons = append(reasons, "目标不能保留代理状态")
	}
	if !r.Enabled && !b.Capabilities.Status {
		reasons = append(reasons, "目标不能保留停用状态")
	}
	if r.Weight != nil && (!b.Capabilities.Weight || a.ID != b.ID) {
		reasons = append(reasons, "记录权重无法可靠映射")
	}
	if a.ID != b.ID && id.typ != "MX" && r.Priority != nil && *r.Priority != 0 {
		reasons = append(reasons, "非 MX 记录的优先级需手动核对")
	}
	if a.Capabilities.ZoneTTL || b.Capabilities.ZoneTTL {
		reasons = append(reasons, "区域共享 TTL，不能逐条设置")
	}
	if (a.ID == "cloudflare") != (b.ID == "cloudflare") && r.TTL == 1 {
		reasons = append(reasons, "自动 TTL 与固定秒数不能互换")
	}
	if len(r.Values) > 1 && b.ID != "huawei" {
		reasons = append(reasons, "多值记录集需逐值核对后处理")
	}
	if id.typ == "MX" && a.ID == "huawei" && len(r.Values) > 1 {
		reasons = append(reasons, "多值 MX 必须保留每个优先级")
	}
	if r.Remark != "" && b.Capabilities.Remark == 0 {
		reasons = append(reasons, "目标不支持记录备注")
	}
	if id.typ == "SPF" && b.ID == "cloudflare" {
		reasons = append(reasons, "目标会将 SPF 改写为 TXT")
	}
	return reasons
}

func mapRow(id groupID, r dns.Record, a, b dns.Descriptor, zone string) (dns.Record, error) {
	r.Name = strings.TrimSuffix(id.name, "."+zone)
	if id.name == zone {
		r.Name = "@"
	}
	r.ID = ""
	r.Version = ""
	r.Type = id.typ
	r.Proxied = proxy(r, a.ID)
	r.Line = id.line
	if r.Line == "default" {
		switch b.ID {
		case "dnspod", "cloudflare":
			r.Line = "0"
			if r.Proxied {
				r.Line = "1"
			}
		case "huawei":
			r.Line = "default_view"
		}
	}
	r.Values = slices.Clone(r.Values)
	if len(r.Values) == 1 {
		r.Value = r.Values[0]
		r.Values = nil
	}
	switch r.Type {
	case "CNAME", "NS", "MX", "PTR", "ALIAS":
		var err error
		for i := range r.Values {
			if r.Values[i], err = dns.CanonicalName(r.Values[i]); err != nil {
				return dns.Record{}, errInvalid
			}
		}
		if len(r.Values) > 0 {
			r.Value = r.Values[0]
		} else if r.Value, err = dns.CanonicalName(r.Value); err != nil {
			return dns.Record{}, errInvalid
		}
	}
	if a.ID != b.ID {
		r.Metadata = nil
	}
	if err := dns.ValidateProviderRecord(r, zone, b.Capabilities); err != nil {
		return dns.Record{}, errInvalid
	}
	return r, nil
}

// ForTarget translates a source row into a creation candidate. Callers must
// separately validate the group's eligibility, authority and fresh state.
func ForTarget(record dns.Record, source, target Snapshot) (dns.Record, error) {
	a, b, zone, err := descriptors(source, target)
	if err != nil {
		return dns.Record{}, err
	}
	id, err := identify(record, zone, a.ID)
	if err != nil {
		return dns.Record{}, err
	}
	if reasons := restrictions(id, record, a, b); len(reasons) > 0 {
		return dns.Record{}, errors.New(strings.Join(reasons, "，"))
	}
	return mapRow(id, record, a, b, zone)
}

// Compare compares whole zones without modifying either input. Provider IDs,
// change timestamps and ordering have no bearing on cross-account equality.
func Compare(source, target Snapshot) ([]DiffGroup, error) {
	return compare(source, target, false)
}

// CompareHistory also reports changes in provider-managed SOA and apex NS.
func CompareHistory(source, target Snapshot) ([]DiffGroup, error) {
	return compare(source, target, true)
}

func compare(source, target Snapshot, includeSystem bool) ([]DiffGroup, error) {
	a, b, zone, err := descriptors(source, target)
	if err != nil {
		return nil, err
	}
	groups := map[groupID]*DiffGroup{}
	targetNames := map[string]bool{}
	targetAliases := map[string]bool{}
	for index, side := range []Snapshot{source, target} {
		for _, r := range side.Records {
			id, err := identify(r, zone, side.Provider)
			if err != nil {
				return nil, err
			}
			if !includeSystem && (id.typ == "SOA" || id.typ == "NS" && id.name == zone) {
				continue
			}
			g := groups[id]
			if g == nil {
				g = &DiffGroup{Key: id.key(), Name: id.name, Type: id.typ, Line: id.line, Route: id.route, Reasons: []string{}, Source: []dns.Record{}, Target: []dns.Record{}}
				groups[id] = g
			}
			if index == 0 {
				g.Source = append(g.Source, r)
			} else {
				g.Target = append(g.Target, r)
				targetNames[id.name] = true
				if id.typ == "CNAME" {
					targetAliases[id.name] = true
				}
			}
		}
	}
	result := make([]DiffGroup, 0, len(groups))
	for id, g := range groups {
		counts := map[member]int{}
		for i, rows := range [][]dns.Record{g.Source, g.Target} {
			descriptor, delta := a, 1
			if i == 1 {
				descriptor, delta = b, -1
			}
			for _, r := range rows {
				entries, err := members(r, id.typ, descriptor)
				if err != nil {
					return nil, err
				}
				for _, entry := range entries {
					counts[entry] += delta
					if counts[entry] == 0 {
						delete(counts, entry)
					}
				}
				if i == 0 {
					reasons := restrictions(id, r, a, b)
					if _, err := mapRow(id, r, a, b, zone); err != nil {
						reasons = append(reasons, "记录类型、内容或 TTL 无法通过目标校验")
					}
					for _, reason := range reasons {
						if !slices.Contains(g.Reasons, reason) {
							g.Reasons = append(g.Reasons, reason)
						}
					}
				}
			}
		}
		switch {
		case len(g.Source) == 0:
			g.Kind = "target_only"
		// A multi-value RRset may be represented as several rows remotely.
		// Equal existing members need no conversion, but vendor-local line
		// and policy identifiers do not establish cross-vendor equivalence.
		case len(counts) == 0 && (a.ID == b.ID || id.line == "default" && id.route == ""):
			g.Kind = "same"
			g.Reasons = []string{}
		case len(g.Reasons) > 0:
			g.Kind = "unsupported"
		case len(g.Target) > 0:
			g.Kind = "conflict"
			g.Reasons = append(g.Reasons, "同组记录的值、数量或解析属性不同")
		case targetAliases[id.name] || id.typ == "CNAME" && targetNames[id.name]:
			g.Kind = "conflict"
			g.Reasons = append(g.Reasons, "目标同名记录与 CNAME 互斥")
		default:
			g.Kind = "add"
		}
		slices.Sort(g.Reasons)
		result = append(result, *g)
	}
	slices.SortFunc(result, func(x, y DiffGroup) int {
		return cmp.Or(cmp.Compare(x.Name, y.Name), cmp.Compare(x.Type, y.Type), cmp.Compare(x.Line, y.Line), cmp.Compare(x.Route, y.Route))
	})
	return result, nil
}

// CanonicalOwner resolves a relative or absolute DNS owner inside zone.
func CanonicalOwner(owner, zone string) (string, error) {
	if owner == "" {
		owner = "@"
	}
	if strings.TrimSpace(owner) != owner {
		return "", errInvalid
	}
	name, err := dns.CanonicalRecordHost(owner, zone)
	if err != nil {
		return "", errInvalid
	}
	return name, nil
}

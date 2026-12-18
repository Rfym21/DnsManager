package dns

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

const (
	dynadotMinTTL        = 300
	dynadotDefaultTTL    = 3600
	dynadotMaxApex       = 20
	dynadotMaxSubdomains = 100
)

var dynadotTypes = map[string]string{
	"a": "A", "aaaa": "AAAA", "cname": "CNAME", "txt": "TXT", "mx": "MX",
	"srv": "SRV", "forward": "REDIRECT_URL", "stealth": "FORWARD_URL",
}

// Direct provider callers share bounded in-process locks. API and worker callers
// supply the database's resource lock to serialize across processes as well.
var dynadotLocks [64]sync.Mutex

type dynadot struct {
	*base
	lockResources func(context.Context, []string) (func(), error)
}

type dynadotRecord struct {
	name, kind, value, extra string
}

type dynadotZone struct {
	ttl     int
	records []dynadotRecord
}

func (p *dynadot) request(ctx context.Context, command, envelope string, q url.Values) (map[string]any, error) {
	key := strings.TrimSpace(p.cfg["apikey"])
	if key == "" {
		return nil, errors.New("Dynadot API Key 不能为空")
	}
	if q == nil {
		q = url.Values{}
	}
	q.Set("key", key)
	q.Set("command", command)
	write := command == "set_dns2"
	client := p.base
	if write {
		// net/http may replay GET on a reused connection. For set_dns2 that
		// could repeat an entire zone overwrite after an ambiguous reply.
		transport := p.client.Transport
		if transport == nil {
			transport = http.DefaultTransport
		}
		if original, ok := transport.(*http.Transport); ok {
			dedicated := original.Clone()
			dedicated.DisableKeepAlives = true
			defer dedicated.CloseIdleConnections()
			copyClient := *p.client
			copyClient.Transport = dedicated
			copyBase := *p.base
			copyBase.client = &copyClient
			client = &copyBase
		}
	}
	raw, status, err := client.raw(ctx, http.MethodGet, "/api3.json", q, nil, http.Header{"Cache-Control": {"no-cache, no-store"}})
	var out map[string]any
	if err != nil || status != http.StatusOK || decodeJSON(raw, &out) != nil {
		// set_dns2 uses GET. A timeout or unreadable reply can still follow a write.
		return nil, responseError(p.kind, status, write, "unexpected Dynadot response")
	}
	if wrapped, exists := out[envelope]; exists {
		out, _ = wrapped.(map[string]any)
	} else if wrapped, exists := out["Response"]; exists {
		out, _ = wrapped.(map[string]any)
	}
	code := str(out, "ResponseCode")
	if code == "" {
		return nil, responseError(p.kind, status, write, "missing Dynadot response code")
	}
	result := strings.TrimSpace(str(out, "Status"))
	if code != "0" {
		return nil, &RemoteError{Provider: p.kind, Status: status, Message: "Dynadot rejected the request"}
	}
	if result != "" && !strings.EqualFold(result, "success") {
		return nil, responseError(p.kind, status, write, "inconsistent Dynadot response")
	}
	return out, nil
}

// Dynadot may use an object instead of an array when there is just one row.
// Reject malformed rows rather than silently shrinking a zone on write-back.
func dynadotRows(raw any) ([]map[string]any, error) {
	switch rows := raw.(type) {
	case nil:
		return nil, nil
	case map[string]any:
		if len(rows) == 0 {
			return nil, nil
		}
		return []map[string]any{rows}, nil
	case []any:
		out := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			m, ok := row.(map[string]any)
			if !ok {
				return nil, errors.New("Dynadot 返回了无效的列表项")
			}
			out = append(out, m)
		}
		return out, nil
	default:
		return nil, errors.New("Dynadot 返回了无效的列表")
	}
}

func (p *dynadot) Validate(ctx context.Context) error {
	_, err := p.ListDomains(ctx, ListOptions{Page: 1, PageSize: 1})
	return err
}

func (p *dynadot) ListDomains(ctx context.Context, options ListOptions) (DomainPage, error) {
	out, err := p.request(ctx, "list_domain", "ListDomainInfoResponse", nil)
	if err != nil {
		return DomainPage{}, err
	}
	rows, err := dynadotRows(out["MainDomains"])
	if err != nil {
		return DomainPage{}, err
	}
	domains := make([]Domain, 0, len(rows))
	for _, row := range rows {
		name, err := CanonicalName(str(row, "Name"))
		if err != nil {
			return DomainPage{}, errors.New("Dynadot 返回了无效的域名")
		}
		domains = append(domains, Domain{ID: name, Name: name})
	}
	return domainPage(domains, options), nil
}

func (p *dynadot) MinTTL(context.Context) (int, error) { return dynadotMinTTL, nil }

func (p *dynadot) readZone(ctx context.Context) (dynadotZone, error) {
	if p.zoneName == "" {
		return dynadotZone{}, errors.New("Dynadot 域名不能为空")
	}
	out, err := p.request(ctx, "get_dns", "GetDnsResponse", url.Values{"domain": {p.zoneName}})
	if err != nil {
		return dynadotZone{}, err
	}
	settings := obj(obj(out, "GetDns"), "NameServerSettings")
	if len(settings) == 0 {
		settings = obj(out, "NameServerSettings")
	}
	if len(settings) == 0 {
		return dynadotZone{}, errors.New("无法读取 Dynadot DNS 配置")
	}
	if !strings.EqualFold(strings.TrimSpace(str(settings, "Type")), "Dynadot DNS") {
		return dynadotZone{}, errors.New("请先在 Dynadot 后台将该域名切换为 Dynadot DNS")
	}
	zone := dynadotZone{ttl: integer(settings, "TTL")}
	if zone.ttl < dynadotMinTTL {
		zone.ttl = dynadotDefaultTTL
	}
	for _, scope := range []string{"MainDomains", "SubDomains"} {
		rows, err := dynadotRows(settings[scope])
		if err != nil {
			return dynadotZone{}, err
		}
		for _, row := range rows {
			rec, err := p.parseRecord(scope == "MainDomains", row)
			if err != nil {
				return dynadotZone{}, err
			}
			zone.records = append(zone.records, rec)
		}
	}
	return zone, nil
}

func (p *dynadot) parseRecord(apex bool, row map[string]any) (dynadotRecord, error) {
	r := dynadotRecord{name: "@", kind: strings.ToLower(strings.TrimSpace(str(row, "RecordType"))), value: str(row, "Value")}
	if !apex {
		r.name = strings.TrimSpace(str(row, "Subhost"))
		if r.name == "" {
			r.name = strings.TrimSpace(str(row, "Subdomain"))
		}
		name, err := asciiRecordName(r.name, p.zoneName)
		if err != nil || relative(name, p.zoneName) == "@" {
			return dynadotRecord{}, errors.New("Dynadot 返回了无法保留的子域名记录")
		}
		r.name = relative(name, p.zoneName)
	}
	if r.kind == "" || row["Value"] == nil {
		return dynadotRecord{}, errors.New("Dynadot 返回了不完整的解析记录")
	}
	for _, field := range []string{"Value2", "Distance", "ForwardType", "Title", "Alias"} {
		if s := str(row, field); s != "" {
			r.extra = s
			break
		}
	}
	if r.kind == "srv" && row["Priority"] != nil && row["Weight"] != nil {
		port := r.extra
		if port == "" {
			port = str(row, "Port")
		}
		if port == "" {
			return dynadotRecord{}, errors.New("Dynadot 返回了缺少端口的 SRV 记录")
		}
		r.value = strings.Join([]string{str(row, "Priority"), str(row, "Weight"), port, r.value}, " ")
		r.extra = ""
	}
	return r, nil
}

func (p *dynadot) saveZone(ctx context.Context, zone dynadotZone) error {
	q := url.Values{"domain": {p.zoneName}, "ttl": {strconv.Itoa(zone.ttl)}}
	apex, sub := 0, 0
	for _, record := range zone.records {
		prefix := "main_record"
		index := strconv.Itoa(apex)
		if record.name == "@" {
			apex++
			if apex > dynadotMaxApex {
				return errors.New("Dynadot 根域名最多支持 20 条解析记录")
			}
		} else {
			prefix, index = "sub_record", strconv.Itoa(sub)
			sub++
			if sub > dynadotMaxSubdomains {
				return errors.New("Dynadot 子域名最多支持 100 条解析记录")
			}
			q.Set("subdomain"+index, record.name)
		}
		q.Set(prefix+"_type"+index, record.kind)
		q.Set(prefix+index, record.value)
		switch record.kind {
		case "mx", "forward", "stealth", "email":
			q.Set(prefix+"x"+index, record.extra)
		default:
			if record.extra != "" {
				q.Set(prefix+"x"+index, record.extra)
			}
		}
	}
	_, err := p.request(ctx, "set_dns2", "SetDnsResponse", q)
	return err
}

func (r dynadotRecord) normalized() dynadotRecord {
	switch r.kind {
	case "a", "aaaa":
		if ip, err := netip.ParseAddr(r.value); err == nil {
			r.value = ip.String()
		}
	case "cname", "mx":
		if name, err := CanonicalName(r.value); err == nil {
			r.value = name
		}
		if r.kind == "mx" {
			n, _ := strconv.Atoi(r.extra)
			r.extra = strconv.Itoa(n)
		}
	case "srv":
		fields := strings.Fields(r.value)
		if len(fields) == 4 {
			if name, err := CanonicalName(fields[3]); err == nil {
				fields[3] = name
			}
			r.value = strings.Join(fields, " ")
		}
	}
	return r
}

func (z dynadotZone) publicRecords(zoneName string) []Record {
	rows := make([]Record, 0, len(z.records))
	seen := map[dynadotRecord]int{}
	for _, raw := range z.records {
		if _, ok := dynadotTypes[raw.kind]; !ok {
			continue
		}
		r := raw.normalized()
		rows = append(rows, r.publicRecord(zoneName, z.ttl, seen[r]))
		seen[r]++
	}
	return rows
}

func (r dynadotRecord) publicRecord(zoneName string, ttl, occurrence int) Record {
	// Content IDs remain valid when unrelated records move and fit the API,
	// certificate cleanup and audit ID fields even for long TXT values.
	id := shaHex(jsonRaw([]string{zoneName, r.name, r.kind, r.value, r.extra, strconv.Itoa(occurrence)}))
	out := Record{ID: id, Name: r.name, Type: dynadotTypes[r.kind], Value: r.value, TTL: ttl, Enabled: true, Line: "default"}
	if r.kind == "mx" {
		priority, _ := strconv.Atoi(r.extra)
		out.Priority = &priority
	}
	return out
}

func (z dynadotZone) find(zoneName, id string) (int, Record) {
	seen := map[dynadotRecord]int{}
	for i, raw := range z.records {
		if _, ok := dynadotTypes[raw.kind]; !ok {
			continue
		}
		r := raw.normalized()
		row := r.publicRecord(zoneName, z.ttl, seen[r])
		if row.ID == id {
			return i, row
		}
		seen[r]++
	}
	return -1, Record{}
}

func (p *dynadot) ListRecords(ctx context.Context, options ListOptions) (RecordPage, error) {
	zone, err := p.readZone(ctx)
	if err != nil {
		return RecordPage{}, err
	}
	if options.Name != "" {
		name, err := asciiRecordName(options.Name, p.zoneName)
		if err != nil {
			return RecordPage{}, err
		}
		options.Name = relative(name, p.zoneName)
	}
	return recordPage(zone.publicRecords(p.zoneName), options), nil
}

func (p *dynadot) GetRecord(ctx context.Context, id string) (Record, error) {
	if !safeRecordID.MatchString(id) {
		return Record{}, ErrNotFound
	}
	zone, err := p.readZone(ctx)
	if err != nil {
		return Record{}, err
	}
	index, record := zone.find(p.zoneName, id)
	if index < 0 {
		return Record{}, ErrNotFound
	}
	return record, nil
}

func (p *dynadot) prepareRecord(record Record) (dynadotRecord, error) {
	if record.Proxied || record.Remark != "" || record.Line != "" && record.Line != "default" {
		return dynadotRecord{}, ErrCapability
	}
	prepared, err := p.base.prepare(record)
	if err != nil {
		return dynadotRecord{}, err
	}
	r := dynadotRecord{name: prepared.Name, value: prepared.Value}
	for wire, kind := range dynadotTypes {
		if prepared.Type == kind {
			r.kind = wire
			break
		}
	}
	switch r.kind {
	case "mx":
		r.extra = strconv.Itoa(*prepared.Priority)
	case "forward", "stealth":
		u, err := url.Parse(r.value)
		if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
			return dynadotRecord{}, errors.New("Dynadot URL 转发需要有效的 HTTP 或 HTTPS 地址")
		}
		r.extra = "1" // Permanent redirect (301).
		if r.kind == "stealth" {
			r.extra = p.zoneName
		}
	case "srv":
		if r.name == "@" {
			return dynadotRecord{}, errors.New("Dynadot 仅支持子域名 SRV 记录")
		}
		fields := strings.Fields(r.value)
		if len(fields) != 4 {
			return dynadotRecord{}, errors.New("SRV 格式为优先级、权重、端口、目标")
		}
		for _, field := range fields[:3] {
			if _, err := strconv.ParseUint(field, 10, 16); err != nil {
				return dynadotRecord{}, errors.New("SRV 优先级、权重与端口必须为 0–65535")
			}
		}
		if fields[3] != "." {
			if _, err := CanonicalName(fields[3]); err != nil {
				return dynadotRecord{}, errors.New("SRV 目标无效")
			}
		}
	case "":
		return dynadotRecord{}, ErrCapability
	}
	return r.normalized(), nil
}

func (p *dynadot) lockZone(ctx context.Context) (func(), error) {
	if p.zoneName == "" {
		return nil, errors.New("Dynadot 域名不能为空")
	}
	if p.lockResources != nil {
		return p.lockResources(ctx, []string{"dynadot-zone:" + p.zoneName})
	}
	// A bounded hash table also covers a zone configured under two API keys.
	sum := sha256.Sum256([]byte(p.zoneName))
	slot := &dynadotLocks[int(sum[0])%len(dynadotLocks)]
	slot.Lock()
	if err := ctx.Err(); err != nil {
		slot.Unlock()
		return nil, err
	}
	return slot.Unlock, nil
}

func (p *dynadot) CreateRecord(ctx context.Context, record Record) (Record, error) {
	return p.writeRecord(ctx, "", record)
}

func (p *dynadot) UpdateRecord(ctx context.Context, id string, record Record) (Record, error) {
	if !safeRecordID.MatchString(id) {
		return Record{}, ErrNotFound
	}
	return p.writeRecord(ctx, id, record)
}

func (p *dynadot) writeRecord(ctx context.Context, id string, record Record) (Record, error) {
	next, err := p.prepareRecord(record)
	if err != nil {
		return Record{}, err
	}
	unlock, err := p.lockZone(ctx)
	if err != nil {
		return Record{}, err
	}
	defer unlock()
	zone, err := p.readZone(ctx)
	if err != nil {
		return Record{}, err
	}
	index := -1
	if id != "" {
		var old Record
		index, old = zone.find(p.zoneName, id)
		if index < 0 {
			return Record{}, ErrNotFound
		}
		if record.Version != "" && record.Version != RecordVersion(old) {
			return Record{}, ErrConflict
		}
		prev := zone.records[index]
		if (prev.kind == "forward" || prev.kind == "stealth") && prev.kind == next.kind && prev.extra != "" {
			next.extra = prev.extra
		}
	}
	occurrence := 0
	for i, other := range zone.records {
		if i == index || other.normalized() != next {
			continue
		}
		if index < 0 || next != zone.records[index].normalized() {
			return Record{}, fmt.Errorf("已存在相同的 Dynadot 解析记录: %w", ErrConflict)
		}
		if i < index {
			occurrence++
		}
	}
	if index < 0 {
		zone.records = append(zone.records, next)
	} else {
		zone.records[index] = next
	}
	if record.TTL >= dynadotMinTTL {
		zone.ttl = record.TTL
	}
	if err := p.saveZone(ctx, zone); err != nil {
		return Record{}, err
	}
	return next.publicRecord(p.zoneName, zone.ttl, occurrence), nil
}

func (p *dynadot) DeleteRecord(ctx context.Context, id string) error {
	if !safeRecordID.MatchString(id) {
		return ErrNotFound
	}
	unlock, err := p.lockZone(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	zone, err := p.readZone(ctx)
	if err != nil {
		return err
	}
	index, _ := zone.find(p.zoneName, id)
	if index < 0 {
		return ErrNotFound
	}
	zone.records = append(zone.records[:index:index], zone.records[index+1:]...)
	return p.saveZone(ctx, zone)
}

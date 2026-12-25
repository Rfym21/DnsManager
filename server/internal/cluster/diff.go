package cluster

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
)

type ownership struct {
	PolicyID, Endpoint, Namespace      string
	Name, Type, Ingress, UID, Services string
	Last                               dns.Record
}

func binding(p Policy, e Entry, record dns.Record) ownership {
	return ownership{p.ID, p.Endpoint, p.Namespace, e.Name, e.Type, e.Ingress, e.UID, e.Services, record}
}
func (o ownership) matches(p Policy, e Entry) bool {
	return o.PolicyID == p.ID && o.Endpoint == p.Endpoint && o.Namespace == p.Namespace && o.Name == e.Name && o.Ingress == e.Ingress && o.UID == e.UID && o.Services == e.Services
}
func group(name, typ string) string { return cryptobox.Hash(name + "/" + typ) }
func ownersFor(ctx context.Context, s *store.Store, p Policy) (map[string]ownership, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT group_key,policy_id,data_ciphertext FROM cluster_record_owners WHERE domain_id=?", p.DomainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ownership{}
	for rows.Next() {
		var key, id, cipher string
		var o ownership
		if err = rows.Scan(&key, &id, &cipher); err != nil {
			return nil, err
		}
		if err = s.Decrypt("cluster-owner:"+p.DomainID+":"+key, cipher, &o); err != nil {
			return nil, err
		}
		if key != group(o.Name, o.Type) || id != o.PolicyID {
			return nil, store.ErrConflict
		}
		out[key] = o
	}
	return out, rows.Err()
}

// Compare returns a report only for an authoritative Kubernetes list and complete DNS zone.
func Compare(ctx context.Context, s *store.Store, p Policy, provider string, desired []Entry, current []dns.Record) ([]Entry, error) {
	owners, err := ownersFor(ctx, s, p)
	if err != nil {
		return nil, err
	}
	return compare(p, provider, desired, current, owners)
}

func compare(p Policy, provider string, desired []Entry, current []dns.Record, owners map[string]ownership) ([]Entry, error) {
	source := zoneplan.Snapshot{Zone: p.Zone, Provider: provider}
	target := source
	target.Records = current
	seen := map[string]bool{}
	blocked := map[string]bool{}
	for i := range desired {
		e := &desired[i]
		if e.Type == "" {
			blocked[e.Name] = true
			continue
		}
		seen[group(e.Name, e.Type)] = true
		if e.Kind != "" {
			continue
		}
		if len(e.Desired) != 1 || e.Name == p.Zone || !within(e.Name, p.Suffix) || !within(e.Name, p.Zone) || e.UID == "" {
			return nil, ErrInvalid
		}
		host := strings.TrimSuffix(e.Name, "."+p.Zone)
		// A relative label ending in the same zone would be interpreted as an
		// absolute owner by provider adapters. Never shorten the selected FQDN.
		if within(host, p.Zone) {
			e.Kind = "conflict"
			e.Reason = "主机名存在相对名歧义"
			continue
		}
		e.Record = dns.Record{Name: host, Type: e.Type, Value: e.Desired[0], TTL: 600, Enabled: true, Line: "default"}
		source.Records = append(source.Records, e.Record)
	}
	groups, err := zoneplan.Compare(source, target)
	if err != nil {
		return nil, err
	}
	byName := map[string][]zoneplan.DiffGroup{}
	txt := map[string]bool{}
	registry := map[string]bool{}
	bindings := map[string][]ownership{}
	for _, g := range groups {
		byName[g.Name] = append(byName[g.Name], g)
		if len(g.Target) > 0 && g.Type == "TXT" {
			txt[g.Name] = true
			// ExternalDNS can use a custom prefix. Recognize resource markers
			// independently of TXT location, without exposing the TXT value.
			for _, record := range g.Target {
				for _, value := range append([]string{record.Value}, record.Values...) {
					for _, field := range strings.Split(value, ",") {
						field = strings.Trim(field, " \"")
						if name, ok := strings.CutPrefix(field, "external-dns/resource=ingress/"+p.Namespace+"/"); ok {
							registry[name] = true
						}
					}
				}
			}
		}
	}
	for _, o := range owners {
		bindings[o.Name] = append(bindings[o.Name], o)
	}
	for i := range desired {
		e := &desired[i]
		if e.Kind != "" {
			continue
		}
		if registry[e.Ingress] {
			e.Kind, e.Reason = "conflict", "外部 DNS 控制器已为该 Ingress 登记所有权"
			continue
		}
		e.Kind, e.Reason = classify(p, e, byName[e.Name], owners, txt, bindings[e.Name])
	}
	for k, o := range owners {
		if o.PolicyID != p.ID || seen[k] || blocked[o.Name] {
			continue
		}
		e := Entry{Diff: Diff{Name: o.Name, Type: o.Type, UID: o.UID, Ingress: o.Ingress, Kind: "review", Reason: "来源已消失或类型变化，仅供人工复核，不会删除", Current: []string{}, Desired: []string{}}}
		for _, g := range byName[o.Name] {
			if g.Type == o.Type {
				for _, r := range g.Target {
					e.Current = append(e.Current, r.Value)
				}
			}
		}
		desired = append(desired, e)
	}
	slices.SortFunc(desired, func(a, b Entry) int { return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Type, b.Type)) })
	return desired, nil
}

func classify(p Policy, e *Entry, groups []zoneplan.DiffGroup, owners map[string]ownership, txt map[string]bool, bindings []ownership) (string, string) {
	for _, g := range groups {
		if g.Type == e.Type {
			for _, r := range g.Target {
				e.Current = append(e.Current, r.Value)
			}
		}
	}
	for _, o := range bindings {
		if o.PolicyID != p.ID {
			return "conflict", "其他集群或策略保留了同名记录的所有权"
		}
		if !o.matches(p, *e) {
			return "conflict", "集群、资源 UID 或关联 Service 已变化"
		}
	}
	for _, prefix := range []string{"", "a-", "aaaa-", "cname-", "external-dns-", "_external-dns.", "_external-dns-", "_dnsmgr."} {
		if txt[prefix+e.Name] {
			return "conflict", "发现同名 TXT 或外部控制器所有权标记"
		}
	}
	var candidate zoneplan.DiffGroup
	for _, g := range groups {
		if g.Type == e.Type && len(g.Source) > 0 {
			candidate = g
		}
		if len(g.Target) == 0 {
			continue
		}
		if g.Route != "" || g.Line != "default" || len(g.Target) != 1 || g.Target[0].Proxied || !g.Target[0].Enabled || g.Target[0].Weight != nil || g.Target[0].Line == "1" {
			return "conflict", "同名记录含代理、停用、路由或多个值"
		}
		owner, ok := owners[group(g.Name, g.Type)]
		if !ok {
			return "conflict", "同名记录由人工或其他控制器管理，禁止接管"
		}
		row := g.Target[0]
		if row.ID == "" || row.Version != owner.Last.Version || dns.RecordVersion(row) != dns.RecordVersion(owner.Last) {
			return "conflict", "云端记录与上次确认的版本不一致"
		}
		if g.Type != e.Type && (g.Type == "CNAME" || e.Type == "CNAME") {
			return "conflict", "同名记录与 CNAME 互斥"
		}
	}
	_, owned := owners[group(e.Name, e.Type)]
	switch candidate.Kind {
	case "same":
		return "same", "已同步"
	case "add":
		if owned {
			return "conflict", "已登记的记录在云端消失，禁止自动重建"
		}
		return "create", "可提交新增计划"
	case "conflict":
		if owned && len(candidate.Target) == 1 {
			if candidate.Target[0].Version == "" {
				return "conflict", "服务商未提供可核验的记录版本"
			}
			return "update", "已确认归属，可提交更新计划"
		}
	}
	return "conflict", "平台无法安全表示该记录"
}

// Candidates omits all manual, ambiguous, waiting and disappeared resources.
func Candidates(rows []Entry) []dns.Record {
	var records []dns.Record
	for _, e := range rows {
		if e.Kind == "create" || e.Kind == "update" {
			records = append(records, e.Record)
		}
	}
	return records
}

// Match requires a single actionable group corresponding to the exact synthetic source.
func Match(rows []Entry, g zoneplan.DiffGroup) (Entry, error) {
	if len(g.Source) == 1 && g.Line == "default" && g.Route == "" {
		for _, e := range rows {
			if e.Name == g.Name && e.Type == g.Type && dns.DesiredEqual(e.Record, g.Source[0]) &&
				((e.Kind == "create" && g.Kind == "add" && len(g.Target) == 0) || (e.Kind == "update" && g.Kind == "conflict" && len(g.Target) == 1)) {
				return e, nil
			}
		}
	}
	return Entry{}, store.ErrConflict
}

// SameSource checks the immutable Kubernetes identities in two independently observed entries.
func (e Entry) SameSource(live Entry) bool {
	return live.UID == e.UID && live.Services == e.Services && live.Ingress == e.Ingress && live.Kind == e.Kind
}

// Confirm records a verifiable, provider-assigned ID after an unambiguous write.
// It cannot transfer ownership from another policy, even across concurrent jobs.
func Confirm(ctx context.Context, s *store.Store, p Policy, provider string, e Entry, confirmed []dns.Record) error {
	if len(confirmed) != 1 || confirmed[0].ID == "" || confirmed[0].Proxied || confirmed[0].Line == "1" || confirmed[0].Weight != nil {
		return store.ErrConflict
	}
	src := zoneplan.Snapshot{Zone: p.Zone, Provider: provider, Records: []dns.Record{e.Record}}
	dst := src
	dst.Records = confirmed
	gs, err := zoneplan.Compare(src, dst)
	if err != nil || len(gs) != 1 || gs[0].Kind != "same" || gs[0].Name != e.Name || gs[0].Type != e.Type {
		return store.ErrConflict
	}
	key := group(e.Name, e.Type)
	owner := binding(p, e, confirmed[0])
	cipher, err := s.Encrypt("cluster-owner:"+p.DomainID+":"+key, owner)
	if err != nil {
		return err
	}
	p.LastSyncAt, p.LastSyncPlanID = time.Now().UTC().Format(time.RFC3339Nano), p.PlanID
	cfg, err := encryptConfig(s, p)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE cluster_sync_policies SET config_ciphertext=? WHERE id=? AND revision=? AND mode='enabled' AND scan_id=? AND plan_id=?`, cfg, p.ID, p.Version, p.ScanID, p.PlanID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return store.ErrConflict
	}
	var changed sql.Result
	switch e.Kind {
	case "create":
		changed, err = tx.ExecContext(ctx, `INSERT INTO cluster_record_owners(domain_id,group_key,policy_id,data_ciphertext) VALUES(?,?,?,?)`, p.DomainID, key, p.ID, cipher)
	case "update":
		changed, err = tx.ExecContext(ctx, `UPDATE cluster_record_owners SET data_ciphertext=? WHERE domain_id=? AND group_key=? AND policy_id=?`, cipher, p.DomainID, key, p.ID)
	default:
		return store.ErrConflict
	}
	if err != nil {
		return err
	}
	if n, _ := changed.RowsAffected(); n != 1 {
		return store.ErrConflict
	}
	return tx.Commit()
}

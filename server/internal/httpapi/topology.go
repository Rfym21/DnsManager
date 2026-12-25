package httpapi

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/zoneplan"
	"github.com/go-chi/chi/v5"
)

func init() { registerFeatureRoutes(func(a *API, r chi.Router) { r.Get("/topology", a.getTopology) }) }

// TopologyResponse is one page of relationships and the user's authorized filters.
type TopologyResponse struct {
	Items      []TopologyEdge   `json:"items"`
	Domains    []TopologyDomain `json:"domains"`
	Pagination map[string]int   `json:"pagination"`
}

// TopologyDomain contains the labels necessary to identify a zone.
type TopologyDomain struct {
	ID        string `json:"id"`
	AccountID string `json:"account_id"`
	Name      string `json:"name"`
	Provider  string `json:"provider"`
}

// TopologyEdge links a host to an alias or address without exposing raw records,
// TXT payloads, credentials or administrative notes.
type TopologyEdge struct {
	DomainID   string    `json:"domain_id"`
	AccountID  string    `json:"account_id"`
	Zone       string    `json:"zone"`
	Provider   string    `json:"provider"`
	Source     string    `json:"source"`
	CapturedAt time.Time `json:"captured_at"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Line       string    `json:"line"`
	Target     string    `json:"target"`
	Enabled    bool      `json:"enabled"`
	Proxied    bool      `json:"proxied"`
	Wildcard   bool      `json:"wildcard"`
	Cycle      bool      `json:"cycle"`
	Shared     bool      `json:"shared"`
	Hosts      []string  `json:"hosts"`
}

type topologyFilter struct {
	account, domain, search, ip, reverse string
	page, size                           int
}

func parseTopologyFilter(r *http.Request) (topologyFilter, bool) {
	values := r.URL.Query()
	q := topologyFilter{account: values.Get("account_id"), domain: values.Get("domain_id"), search: strings.ToLower(strings.TrimSpace(values.Get("search"))), page: 1, size: 20}
	if raw := values.Get("page"); raw != "" {
		q.page, _ = strconv.Atoi(raw)
	}
	if raw := values.Get("page_size"); raw != "" {
		q.size, _ = strconv.Atoi(raw)
	}
	if q.page < 1 || q.page > 1000000 || q.size < 1 || q.size > 100 || len(q.search) > 1024 {
		return q, false
	}
	if raw := strings.TrimSpace(values.Get("ip")); raw != "" {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" {
			return q, false
		}
		q.ip = ip.String()
	}
	if raw := strings.TrimSpace(values.Get("reverse")); raw != "" {
		q.reverse = topologyTarget(raw)
		if q.reverse == "" {
			return q, false
		}
	}
	return q, true
}

func (a *API) getTopology(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.DomainID != "" || !p.AllowsScope("dns:read") {
		a.fail(w, r, 403, "forbidden", "拓扑需要整域读取权限，单域登录不可用")
		return
	}
	q, ok := parseTopologyFilter(r)
	if !ok {
		a.fail(w, r, 400, "invalid_topology_filter", "请检查分页、IP 或完整主机名")
		return
	}
	ctx := r.Context()
	domains, err := a.Store.Domains(ctx, p)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	hosts := make(map[string][]string)
	if p.Admin() && p.AllowsScope("admin") {
		accounts, err := a.Store.Objects(ctx, "deploy_accounts")
		if err != nil {
			a.internal(w, r, err)
			return
		}
		for _, account := range accounts {
			// Project only a literal host. Never resolve or expose deployment credentials.
			var config struct {
				Provider string `json:"provider"`
				Config   struct {
					Host string `json:"host"`
				} `json:"config"`
			}
			if !account.Active || json.Unmarshal(account.Data, &config) != nil || (config.Provider != "ssh" && config.Provider != "ftp") {
				continue
			}
			if host := topologyTarget(config.Config.Host); host != "" {
				hosts[host] = append(hosts[host], account.Name)
			}
		}
	}
	result := TopologyResponse{Domains: []TopologyDomain{}}
	rows := []TopologyEdge{}
	// Filter before graph construction to prevent counts and cycles involving
	// hidden domains from becoming an oracle for membership.
	for _, d := range domains {
		if d.Hidden {
			continue
		}
		allowed, err := a.Store.CanDomain(ctx, p, d.ID, "dns:read")
		if err != nil {
			a.internal(w, r, err)
			return
		}
		if !allowed {
			continue
		}
		result.Domains = append(result.Domains, TopologyDomain{ID: d.ID, AccountID: d.AccountID, Name: d.Name, Provider: d.Provider})
		if q.account != "" && q.account != d.AccountID || q.domain != "" && q.domain != d.ID {
			continue
		}
		snapshot, err := zoneplan.Latest(ctx, a.Store, d.ID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			a.internal(w, r, err)
			return
		}
		if snapshot.DomainID == d.ID && snapshot.AccountID == d.AccountID && snapshot.Status == "complete" && snapshot.Source != "cluster" {
			rows = append(rows, topologyEdges(snapshot, hosts)...)
		}
	}
	annotateTopology(rows)
	var refs map[int]bool
	if q.reverse != "" {
		refs = topologyReferences(rows, q.reverse)
	}
	filtered := rows[:0]
	for i, e := range rows {
		if refs != nil && !refs[i] || q.ip != "" && e.Target != q.ip || q.search != "" && !strings.Contains(e.Name, q.search) && !strings.Contains(e.Target, q.search) {
			continue
		}
		filtered = append(filtered, e)
	}
	slices.SortStableFunc(filtered, func(a, b TopologyEdge) int {
		return cmp.Or(strings.Compare(a.Zone, b.Zone), strings.Compare(a.AccountID, b.AccountID), strings.Compare(a.Name, b.Name), strings.Compare(a.Type, b.Type), strings.Compare(a.Line, b.Line), strings.Compare(a.Target, b.Target))
	})
	start := min((q.page-1)*q.size, len(filtered))
	result.Items = filtered[start:min(start+q.size, len(filtered))]
	result.Pagination = map[string]int{"total": len(filtered)}
	send(w, 200, result)
}

func topologyTarget(value string) string {
	value = strings.TrimSpace(value)
	if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
		return ip.String()
	}
	value = strings.TrimSuffix(value, ".")
	// Normalize service labels and wildcard aliases with the same rules as
	// snapshot comparison. An alias target may be outside the owner's zone.
	last := value[strings.LastIndex(value, ".")+1:]
	name, err := zoneplan.CanonicalOwner(value+".", last)
	if err != nil {
		return ""
	}
	return name
}

func topologyEdges(snapshot zoneplan.Snapshot, hosts map[string][]string) []TopologyEdge {
	captured := snapshot.CreatedAt
	if snapshot.CompletedAt != nil {
		captured = *snapshot.CompletedAt
	}
	edges := make([]TopologyEdge, 0)
	for _, r := range snapshot.Records {
		typ := strings.ToUpper(r.Type)
		if typ != "A" && typ != "AAAA" && typ != "CNAME" {
			continue
		}
		name, err := zoneplan.CanonicalOwner(r.Name, snapshot.Zone)
		if err != nil {
			continue
		}
		values := r.Values
		if len(values) == 0 {
			values = []string{r.Value}
		}
		for _, raw := range values {
			target := topologyTarget(raw)
			if target == "" {
				continue
			}
			ip, err := netip.ParseAddr(target)
			if typ == "A" && !ip.Is4() || typ == "AAAA" && !ip.Is6() || typ == "CNAME" && err == nil {
				continue
			}
			proxyLine := (snapshot.Provider == "cloudflare" || snapshot.Provider == "aliyunesa") && r.Line == "1"
			edge := TopologyEdge{
				DomainID: snapshot.DomainID, AccountID: snapshot.AccountID, Zone: snapshot.Zone,
				Source: snapshot.Source, Provider: snapshot.Provider, CapturedAt: captured,
				Name: name, Type: typ, Line: r.Line, Target: target, Enabled: r.Enabled,
				Proxied: r.Proxied || proxyLine, Wildcard: strings.HasPrefix(name, "*."), Hosts: []string{},
			}
			if !edge.Proxied && edge.Enabled {
				if name != target {
					edge.Hosts = append(edge.Hosts, hosts[name]...)
				}
				edge.Hosts = append(edge.Hosts, hosts[target]...)
			}
			edges = append(edges, edge)
		}
	}
	return edges
}

type topologyNode struct{ account, name string }

// Identify exact cycle members using Tarjan's strongly connected components.
// An alias leading into a loop is not itself a member of the loop.
func annotateTopology(rows []TopologyEdge) {
	owners := make(map[string]topologyNode)
	shared := make(map[string]bool)
	aliases := make(map[topologyNode][]topologyNode)
	for _, e := range rows {
		if !e.Enabled {
			continue
		}
		owner := topologyNode{e.AccountID, e.Name}
		if e.Type == "CNAME" {
			aliases[owner] = append(aliases[owner], topologyNode{e.AccountID, e.Target})
		} else {
			if prior, ok := owners[e.Target]; ok && prior != owner {
				shared[e.Target] = true
			}
			owners[e.Target] = owner
		}
	}
	index := map[topologyNode]int{}
	low := map[topologyNode]int{}
	component := map[topologyNode]int{}
	stack := []topologyNode{}
	var visit func(topologyNode)
	visit = func(v topologyNode) {
		index[v] = len(index) + 1
		low[v] = index[v]
		stack = append(stack, v)
		for _, w := range aliases[v] {
			if index[w] == 0 {
				visit(w)
				low[v] = min(low[v], low[w])
			} else if component[w] == 0 {
				low[v] = min(low[v], index[w])
			}
		}
		if index[v] == low[v] {
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				component[w] = index[v]
				if w == v {
					break
				}
			}
		}
	}
	for v := range aliases {
		if index[v] == 0 {
			visit(v)
		}
	}
	for i, e := range rows {
		if !e.Enabled {
			continue
		}
		if e.Type == "CNAME" {
			rows[i].Cycle = component[topologyNode{e.AccountID, e.Name}] == component[topologyNode{e.AccountID, e.Target}]
		} else {
			rows[i].Shared = shared[e.Target]
		}
	}
}

// Start from every visible match, then follow incoming CNAME edges strictly
// within each originating account. Visiting an edge once also bounds loops.
func topologyReferences(rows []TopologyEdge, target string) map[int]bool {
	incoming := make(map[topologyNode][]int)
	hit := map[int]bool{}
	queue := []int{}
	for i, e := range rows {
		if !e.Enabled {
			continue
		}
		if e.Type == "CNAME" {
			node := topologyNode{e.AccountID, e.Target}
			incoming[node] = append(incoming[node], i)
		}
		if e.Target == target {
			queue = append(queue, i)
			hit[i] = true
		}
	}
	for len(queue) > 0 {
		row := rows[queue[0]]
		queue = queue[1:]
		node := topologyNode{row.AccountID, row.Name}
		for _, i := range incoming[node] {
			if !hit[i] {
				hit[i] = true
				queue = append(queue, i)
			}
		}
		delete(incoming, node)
	}
	return hit
}

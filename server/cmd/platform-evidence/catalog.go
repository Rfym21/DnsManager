package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/dns-manager/dnsmgr/server/internal/httpapi"
	"github.com/dns-manager/dnsmgr/server/internal/providers/deploy"
	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

type catalog struct {
	Date      string     `json:"date"`
	Version   string     `json:"version"`
	Platforms []platform `json:"platforms"`
}
type platform struct {
	Kind       string      `json:"kind"`
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Note       string      `json:"note,omitempty"`
	Operations []operation `json:"operations"`
}
type operation struct {
	ID    string    `json:"id"`
	Name  string    `json:"name"`
	Mock  *evidence `json:"mock,omitempty"`
	Read  *evidence `json:"read,omitempty"`
	Write *evidence `json:"write,omitempty"`
}
type evidence struct {
	Date    string `json:"date"`
	Version string `json:"version"`
	Source  string `json:"source"`
}

func (p *platform) add(id, name string) {
	p.Operations = append(p.Operations, operation{ID: id, Name: name})
}

func dnsInventory(items []dns.Descriptor) ([]platform, error) {
	var entries []platform
	for _, d := range items {
		if d.Category != "dns" {
			continue
		}
		if !d.Implemented {
			return nil, fmt.Errorf("dns/%s missing from factory", d.ID)
		}
		adapter, err := dns.New(d.ID, nil, "offline", "example.test")
		if err != nil {
			return nil, fmt.Errorf("dns/%s constructor: %w", d.ID, err)
		}
		if adapter == nil || adapter.Descriptor().ID != d.ID {
			return nil, fmt.Errorf("dns/%s factory mismatch", d.ID)
		}
		p := platform{Kind: "dns", ID: d.ID, Name: d.Name}
		p.add("validate", "验证账户")
		p.add("list_domains", "域名列表")
		p.add("list_records", "记录列表")
		// These providers have explicit response-envelope checks in dns.ListSnapshotRecords.
		switch d.ID {
		case "cloudflare", "dnspod", "aliyun":
			p.add("snapshot_page", "快照分页完整性检查")
		}
		p.add("get_record", "读取记录")
		p.add("create_record", "新增记录")
		p.add("update_record", "修改记录")
		p.add("delete_record", "删除记录")
		c := d.Capabilities
		for _, optional := range []struct {
			supported bool
			id, name  string
		}{
			{c.CreateDomain, "create_domain", "创建域名"}, {c.Status, "status", "启停记录"}, {c.Remark > 0, "remark", "记录备注"},
			{c.Logs, "logs", "变更日志"}, {c.Weight, "weight", "记录权重"}, {c.WeightGroups, "weight_groups", "权重组"},
			{c.Groups, "groups", "记录分组"}, {c.Aliases, "aliases", "域名别名"}, {c.AliasRecord, "alias_record", "ALIAS 记录"},
			{c.Redirect, "redirect", "URL 转发"}, {c.Sort, "sort", "排序"},
		} {
			if optional.supported {
				p.add(optional.id, optional.name)
			}
		}
		var notes []string
		if c.ZoneTTL {
			notes = append(notes, "全域共享 TTL")
		}
		if c.ClientPagination {
			notes = append(notes, "客户端分页")
		}
		if len(c.RecordTypes) > 0 {
			notes = append(notes, "声明类型 "+strings.Join(c.RecordTypes, " / "))
		}
		p.Note = strings.Join(notes, " · ")
		entries = append(entries, p)
	}
	return entries, nil
}

// Only instantiate providers. Never call Validate or contact any endpoint.
func inventory() ([]platform, error) {
	entries, err := dnsInventory(dns.Metadata())
	if err != nil {
		return nil, err
	}
	for _, d := range deploy.Catalog {
		cfg := map[string]string{"url": "https://offline.test", "api_key": "offline", "AccessKeyId": "offline", "AccessKeySecret": "offline",
			"kubeconfig": `current-context: offline
contexts: [{name: offline, context: {cluster: local, user: local}}]
clusters: [{name: local, cluster: {server: 'https://offline.test'}}]
users: [{name: local, user: {token: offline}}]`}
		adapter, err := deploy.New(d.ID, cfg, deploy.Options{})
		if err != nil {
			return nil, fmt.Errorf("deploy/%s constructor: %w", d.ID, err)
		}
		if !d.Implemented || adapter == nil {
			return nil, fmt.Errorf("deploy/%s factory mismatch", d.ID)
		}
		p := platform{Kind: "deploy", ID: d.ID, Name: d.Name}
		p.add("validate", "校验配置")
		p.add("deploy", "部署证书")
		entries = append(entries, p)
	}
	for _, tool := range httpapi.MCPToolInventory() {
		p := platform{Kind: "mcp", ID: tool.Name, Name: tool.Name, Note: "工具作用域 " + tool.Scope}
		for _, action := range tool.Actions {
			p.add(action, action)
		}
		entries = append(entries, p)
	}
	return entries, nil
}

var categories = []struct {
	kind, name string
	count      int
	factoryIDs func() []string
}{
	{"dns", "DNS 解析", 23, dns.ImplementedKinds},
	{"deploy", "证书部署", 51, deploy.ImplementedKinds},
	{"mcp", "MCP 工具", 28, nil},
}

func checkInventory(entries []platform) error {
	ids := map[string]map[string]bool{"dns": {}, "deploy": {}, "mcp": {}}
	for _, p := range entries {
		if ids[p.Kind] == nil || p.ID == "" || p.Name == "" || len(p.Operations) == 0 || ids[p.Kind][p.ID] {
			return fmt.Errorf("invalid or duplicate platform %s/%s", p.Kind, p.ID)
		}
		ids[p.Kind][p.ID] = true
		actions := map[string]bool{}
		for _, op := range p.Operations {
			if op.ID == "" || op.Name == "" || actions[op.ID] {
				return fmt.Errorf("invalid or duplicate operation %s/%s/%s", p.Kind, p.ID, op.ID)
			}
			actions[op.ID] = true
		}
	}
	for _, c := range categories {
		actual := slices.Sorted(maps.Keys(ids[c.kind]))
		if len(actual) != c.count {
			return fmt.Errorf("%s count: got %d, expected %d; catalog=%v", c.kind, len(actual), c.count, actual)
		}
		if c.factoryIDs != nil && !slices.Equal(c.factoryIDs(), actual) {
			return fmt.Errorf("%s inventory mismatch: catalog=%v factory=%v", c.kind, actual, c.factoryIDs())
		}
	}
	return nil
}

package httpapi

import (
	"github.com/dns-manager/dnsmgr/server/internal/store"
	"sort"
	"strings"
)

type mcpTool struct {
	name, scope string
	actions     map[string]string
}

// Route templates are fixed server-side. Only single path components are substituted.
func mcpTools() []mcpTool {
	const domain = "/domains/{domain_id}"
	const records = domain + "/records"
	const host = domain + "/cloudflare/hostnames"
	const tunnels = "/accounts/{account_id}/cloudflare/tunnels"
	const tunnel = tunnels + "/{tunnel_id}"
	tools := []mcpTool{
		{"get_overview", "dns:read", map[string]string{"stat": "GET /dashboard"}},
		{"list_provider_types", "admin", map[string]string{"query": "GET /providers"}},
		{"operation_log_query", "admin", map[string]string{"list": "GET /audit"}},
		{"dns_account_query", "admin", map[string]string{"list": "GET /accounts", "get": "GET /accounts/{account_id}"}},
		{"dns_account_manage", "admin", map[string]string{"add": "POST /accounts", "edit": "PATCH /accounts/{account_id}", "del": "DELETE /accounts/{account_id}", "verify": "POST /accounts/{account_id}/verify"}},
		{"domain_query", "dns:read", map[string]string{"list": "GET /domains", "get": "GET " + domain, "info": "GET " + domain + "/dates", "quickinfo": "GET " + domain + "/capabilities", "aliases": "GET " + domain + "/provider-aliases", "remote_list": "GET /accounts/{account_id}/domains", "categories": "GET /objects/categories"}},
		{"domain_manage", "admin", map[string]string{
			"batch_add": "批量新增 domains 数组，每项含 name、account_id、provider_domain_id",
			"batch_del": "按 ids 列表删除域名", "batch_remark": "按 ids 列表修改 remark", "batch_set_notice": "按 ids 列表修改 is_notice", "set_category": "按 ids 列表修改 category", "add": "POST /domains", "edit": "PATCH " + domain, "del": "DELETE " + domain, "refresh_expire": "POST " + domain + "/dates/refresh", "update_date": "PUT " + domain + "/dates", "alias_add": "POST " + domain + "/provider-aliases", "alias_delete": "DELETE " + domain + "/provider-aliases/{alias_id}"}},
		{"domain_category_manage", "admin", map[string]string{"add": "POST /objects/categories", "edit": "PATCH /objects/categories/{id}", "del": "DELETE /objects/categories/{id}"}},
		{"record_query", "dns:read", map[string]string{"list": "GET " + records, "get": "GET " + records + "/{record_id}", "subdomain": "GET " + records, "log": "GET " + domain + "/record-logs", "groups": "GET " + domain + "/record-groups", "check": "GET " + records + "/{record_id}/check", "weight_list": "GET " + domain + "/weights"}},
		{"record_manage", "dns:write", map[string]string{"edit_by_name": "按 domain_id、name、type 更新默认线路记录的 value", "add": "POST " + records, "update": "PATCH " + records + "/{record_id}", "delete": "DELETE " + records + "/{record_id}", "set_status": "PUT " + records + "/{record_id}/status", "set_remark": "PUT " + records + "/{record_id}/remark", "batch": "POST /record-batches", "batch_edit": "POST /record-batches", "batch_add": "POST /record-batches", "weight_status": "PUT " + domain + "/weights", "weight_update": "PUT " + domain + "/weights", "set_group": "PUT " + domain + "/record-groups"}},
		{"cf_hostname_query", "admin", map[string]string{"list": "GET " + host, "txt_targets": "GET " + host + "/txt-targets", "fallback_get": "GET " + domain + "/cloudflare/fallback", "dcv_uuid": "GET " + domain + "/cloudflare/dcv"}},
		{"cf_hostname_manage", "admin", map[string]string{"add": "POST " + host, "update": "PATCH " + host + "/{hostname_id}", "delete": "DELETE " + host + "/{hostname_id}", "batch_add": "POST " + host + "/batch", "batch_update": "POST " + host + "/batch", "batch_delete": "POST " + host + "/batch", "refresh": "POST " + host + "/{hostname_id}/refresh", "fallback_set": "PUT " + domain + "/cloudflare/fallback", "fallback_delete": "DELETE " + domain + "/cloudflare/fallback"}},
		{"cf_tunnel_query", "admin", map[string]string{"list": "GET " + tunnels, "token": "GET " + tunnel + "/token", "public_hostnames": "GET " + tunnel + "/ingress", "cidr_routes": "GET " + tunnel + "/cidr-routes", "hostname_routes": "GET " + tunnel + "/hostname-routes"}},
		{"cf_tunnel_manage", "admin", map[string]string{"add": "POST " + tunnels, "delete": "DELETE " + tunnel, "public_hostname_save": "PUT " + tunnel + "/ingress", "public_hostname_delete": "PUT " + tunnel + "/ingress", "cidr_add": "POST " + tunnel + "/cidr-routes", "cidr_delete": "DELETE " + tunnel + "/cidr-routes/{route_id}", "hostname_route_add": "POST " + tunnel + "/hostname-routes", "hostname_route_delete": "DELETE " + tunnel + "/hostname-routes/{route_id}"}},
	}
	for _, resource := range []struct {
		prefix, kind string
		actions      []string
	}{
		{"cert_account", "issuer_accounts", []string{"test"}}, {"cert_order", "certificates", []string{"execute", "renew", "cancel", "revoke"}},
		{"cert_deploy", "deployments", []string{"execute", "test"}}, {"cert_cname", "delegations", []string{"test"}},
		{"dmonitor", "monitors", []string{"execute", "test"}}, {"optimizeip", "optimizations", []string{"execute", "test", "quota"}}, {"schedule", "schedules", []string{"execute", "preview"}},
	} {
		base := "/objects/" + resource.kind
		item := base + "/{id}"
		query := map[string]string{"list": "GET " + base, "get": "GET " + item, "show_log": "GET /jobs/{job_id}/logs", "jobs": "GET /jobs"}
		manage := map[string]string{"add": "POST " + base, "edit": "PATCH " + item, "del": "DELETE " + item, "pause": "POST " + item + "/actions/pause", "resume": "POST " + item + "/actions/resume"}
		for _, action := range resource.actions {
			manage[action] = "POST " + item + "/actions/" + action
		}
		if resource.prefix == "dmonitor" || resource.prefix == "schedule" || resource.prefix == "cert_deploy" || resource.prefix == "optimizeip" {
			manage["set_active"] = "按 id 和 active 启用或暂停"
		}
		if resource.prefix == "dmonitor" || resource.prefix == "schedule" || resource.prefix == "cert_order" || resource.prefix == "cert_deploy" {
			manage["batch"] = "按 ids 执行 act（open、close、delete 等）"
		}
		switch resource.prefix {
		case "cert_order", "cert_deploy":
			manage["process"] = manage["execute"]
			manage["reset"] = "POST " + item + "/actions/reset"
			if resource.prefix == "cert_order" {
				manage["set_auto"] = "按 id 和 isauto 设置自动续期"
			}
		case "cert_cname":
			manage["check"] = manage["test"]
		case "dmonitor":
			manage["clean_logs"] = "按 days 清理已结束的监控任务日志"
			query["overview"] = "GET /monitors/overview"
			query["info"] = query["get"]
			query["logs"] = "GET /objects/monitors/{id}/history"
		case "optimizeip":
			manage["run"] = manage["execute"]
			query["api_balance"] = "GET /optimizations/quotas"
		}
		if resource.prefix == "cert_account" || resource.prefix == "cert_deploy" {
			query["deploy_accounts"] = "GET /objects/deploy_accounts"
			manage["deploy_account_add"] = "POST /objects/deploy_accounts"
			manage["deploy_account_edit"] = "PATCH /objects/deploy_accounts/{id}"
			manage["deploy_account_del"] = "DELETE /objects/deploy_accounts/{id}"
			manage["deploy_account_test"] = "POST /objects/deploy_accounts/{id}/actions/test"
		}
		tools = append(tools, mcpTool{resource.prefix + "_query", "admin", query}, mcpTool{resource.prefix + "_manage", "admin", manage})
	}
	return tools
}

func availableTools(p store.Principal) []mcpTool {
	var allowed []mcpTool
	for _, tool := range mcpTools() {
		if !p.AllowsScope(tool.scope) || (tool.scope == "admin" && !p.Admin()) {
			continue
		}
		if tool.name == "domain_query" && (!p.Admin() || !p.AllowsScope("admin")) {
			delete(tool.actions, "remote_list")
			delete(tool.actions, "categories")
		}
		allowed = append(allowed, tool)
	}
	return allowed
}
func (t mcpTool) schema() map[string]any {
	actions := []string{}
	properties := map[string]any{"body": map[string]string{"type": "object", "description": "对应 API 的 JSON 请求体，资源写入使用 name, active, domain_id, data，编辑需 version"}, "query": map[string]string{"type": "object", "description": "筛选条件及分页参数"}}
	readOnly := true
	for action, route := range t.actions {
		actions = append(actions, action)
		readOnly = readOnly && strings.HasPrefix(route, "GET ")
		for _, part := range strings.Split(route, "/") {
			if strings.HasPrefix(part, "{") {
				properties[strings.Trim(part, "{}")] = map[string]string{"type": "string"}
			}
		}
	}
	if _, ok := t.actions["batch"]; ok || t.name == "domain_manage" {
		properties["ids"] = map[string]any{"type": "array", "items": map[string]string{"type": "string"}}
	}
	if t.actions["set_active"] != "" {
		properties["active"] = map[string]string{"type": "boolean"}
	}
	if t.actions["set_auto"] != "" {
		properties["isauto"] = map[string]string{"type": "boolean"}
	}
	if t.actions["batch"] != "" {
		properties["act"] = map[string]string{"type": "string"}
	}
	if t.actions["clean_logs"] != "" {
		properties["days"] = map[string]string{"type": "integer"}
	}
	sort.Strings(actions)
	conditions := t.enrichSchema(properties)
	if t.name == "record_manage" {
		properties["risk_confirmation"] = map[string]string{"type": "string", "description": "高风险批次须先向用户展示 batch_risk 的影响与原因，用户明确同意后才可用原参数和 batch_risk.confirmation 重试。"}
	}
	properties["action"] = map[string]any{"type": "string", "enum": actions}
	required := []string{}
	if len(actions) > 1 {
		required = append(required, "action")
	}
	description := "使用 DNS Manager /api/v1 接口。路径参数直接填写，查询参数放入 query，写入参数放入 body。"
	for _, name := range actions {
		description += "\n" + name + " → " + t.actions[name]
	}
	return map[string]any{"name": t.name, "description": description + " 兼容已列出的上游字段；所有资源标识使用本项目 UUID。body/query 可直接传本项目契约。", "inputSchema": map[string]any{"type": "object", "properties": properties, "required": required, "allOf": conditions}, "annotations": map[string]bool{"readOnlyHint": readOnly, "destructiveHint": !readOnly}}
}

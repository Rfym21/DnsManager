package httpapi

import (
	_ "embed"
	"encoding/json"
	"sort"
	"strings"
)

// Field names and descriptions from upstream e10581732cf6df4551dd7d2b8bb89225363ab239.
// Resource identities deliberately use this application's UUIDs.
//
//go:embed mcp_inputs.json
var mcpInputs []byte

func (t mcpTool) enrichSchema(properties map[string]any) []map[string]any {
	var legacy map[string]map[string]any
	json.Unmarshal(mcpInputs, &legacy)
	for key, schema := range legacy[t.name] {
		if properties[key] == nil {
			properties[key] = schema
		}
	}
	for _, key := range []string{"name", "record_id", "domain_id", "account_id", "provider_domain_id", "category", "provider", "operation", "mode", "probe", "target", "source_provider", "source_url", "certificate_id", "private_key", "fullchain", "processid", "job_id", "outcome", "log_action", "search", "from", "to", "sort", "order", "proxy_mode"} {
		if properties[key] == nil {
			properties[key] = map[string]any{"type": "string"}
		}
	}
	for _, key := range []string{"ttl", "priority", "key_size", "frequency_seconds", "timeout_seconds", "failures", "recoveries", "condition_threshold", "record_count", "interval_seconds", "renew_before_days", "page", "page_size"} {
		if properties[key] == nil {
			properties[key] = map[string]any{"type": "integer"}
		}
	}
	for _, key := range []string{"hidden", "quicklogin_enabled", "expiry_notice_enabled", "active", "auto_renew", "auto_deploy", "proxied", "enabled", "include_pfx", "reset", "create"} {
		if properties[key] == nil {
			properties[key] = map[string]any{"type": "boolean"}
		}
	}
	for _, key := range []string{"data", "config", "record", "target_config", "source_config", "window", "retry_policy", "weights"} {
		if properties[key] == nil {
			properties[key] = map[string]any{"type": "object"}
		}
	}
	for _, key := range []string{"domain_ids", "record_names", "condition_ids", "ip_types"} {
		if properties[key] == nil {
			properties[key] = map[string]any{"type": "array", "items": map[string]string{"type": "string"}}
		}
	}
	properties["records"] = map[string]any{"type": "array", "items": map[string]string{"type": "object"}}
	if t.name == "cert_order_manage" {
		properties["aid"] = map[string]any{"anyOf": []any{map[string]string{"type": "string"}, map[string]any{"const": -1}}, "description": "证书账户 UUID；-1 表示手动上传证书"}
	}
	conditions := []map[string]any{}
	actions := []string{}
	for action := range t.actions {
		actions = append(actions, action)
	}
	sort.Strings(actions)
	for _, action := range actions {
		route := t.actions[action]
		requirements := []any{}
		for _, part := range strings.Split(route, "/") {
			if !strings.HasPrefix(part, "{") {
				continue
			}
			key := strings.Trim(part, "{}")
			alternatives := []any{map[string]any{"required": []string{key}}}
			aliases := map[string][]string{"domain_id": {"did", "id"}, "account_id": {"aid", "id"}, "record_id": {"recordid"}, "job_id": {"processid", "id"}}
			for _, alias := range aliases[key] {
				alternatives = append(alternatives, map[string]any{"required": []string{alias}})
			}
			alternatives = append(alternatives, map[string]any{"required": []string{"body"}})
			requirements = append(requirements, map[string]any{"anyOf": alternatives})
		}
		if len(requirements) > 0 {
			conditions = append(conditions, map[string]any{"if": map[string]any{"properties": map[string]any{"action": map[string]string{"const": action}}, "required": []string{"action"}}, "then": map[string]any{"allOf": requirements}})
		}
	}
	return conditions
}

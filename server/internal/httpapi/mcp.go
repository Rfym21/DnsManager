package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/go-chi/chi/v5"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"
)

type rpcMessage struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}
type rpcResponse struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   any             `json:"error,omitempty"`
}

func rpcError(id json.RawMessage, code int, message string) *rpcResponse {
	return &rpcResponse{Version: "2.0", ID: id, Error: map[string]any{"code": code, "message": message}}
}
func (a *API) mcp(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.sameOrigin(r) {
		a.fail(w, r, 403, "forbidden", "请求来源不受信任")
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		w.Header().Set("WWW-Authenticate", "Bearer")
		a.fail(w, r, 401, "unauthorized", "需要 API 凭据")
		return
	}
	a.authenticate(http.HandlerFunc(a.mcpRequest)).ServeHTTP(w, r)
}
func (a *API) mcpRequest(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil {
		a.fail(w, r, 413, "too_large", "请求体超过限制")
		return
	}
	raw = bytes.TrimSpace(raw)
	if !json.Valid(raw) {
		send(w, 200, rpcError(nil, -32700, "Parse error"))
		return
	}
	batch := raw[0] == '['
	messages := []json.RawMessage{raw}
	if batch {
		r = r.WithContext(context.WithValue(r.Context(), mcpBatchKey{}, ""))
		if json.Unmarshal(raw, &messages) != nil || len(messages) == 0 || len(messages) > 100 {
			send(w, 200, rpcError(nil, -32600, "Invalid batch"))
			return
		}
	}
	replies := []*rpcResponse{}
	for _, message := range messages {
		if reply := a.rpc(r, message); reply != nil {
			replies = append(replies, reply)
		}
	}
	if len(replies) == 0 {
		w.WriteHeader(202)
		return
	}
	if batch {
		send(w, 200, replies)
	} else {
		send(w, 200, replies[0])
	}
}
func (a *API) rpc(r *http.Request, raw json.RawMessage) *rpcResponse {
	var m rpcMessage
	if json.Unmarshal(raw, &m) != nil || m.Version != "2.0" || m.Method == "" || (len(m.ID) > 0 && !strings.ContainsRune("\"-0123456789n", rune(m.ID[0]))) {
		return rpcError(nil, -32600, "Invalid Request")
	}
	if m.ID == nil {
		return nil
	}
	var params struct {
		Version   string         `json:"protocolVersion"`
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if len(m.Params) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(m.Params))
		decoder.UseNumber()
		if decoder.Decode(&params) != nil {
			return rpcError(m.ID, -32602, "Invalid params")
		}
	}
	response := &rpcResponse{Version: "2.0", ID: m.ID}
	switch m.Method {
	case "initialize":
		switch params.Version {
		case "2025-06-18", "2025-03-26", "2024-11-05":
		default:
			params.Version = "2025-06-18"
		}
		response.Result = map[string]any{"protocolVersion": params.Version, "serverInfo": map[string]string{"name": "dnsmgr", "version": a.Version}, "capabilities": map[string]any{"tools": map[string]bool{"listChanged": false}}, "instructions": "使用 domain_query 获取域名 ID，使用 list_provider_types 查询平台字段。"}
	case "ping":
		response.Result = struct{}{}
	case "tools/list":
		schemas := []map[string]any{}
		for _, tool := range availableTools(principal(r)) {
			schemas = append(schemas, tool.schema())
		}
		response.Result = map[string]any{"tools": schemas}
	case "tools/call":
		for _, tool := range availableTools(principal(r)) {
			if tool.name != params.Name {
				continue
			}
			result, err := a.callTool(r, tool, params.Arguments)
			if err != nil {
				return rpcError(m.ID, -32602, err.Error())
			}
			response.Result = result
			return response
		}
		return rpcError(m.ID, -32602, "Unknown or unauthorized tool")
	default:
		return rpcError(m.ID, -32601, "Method not found")
	}
	return response
}

func (a *API) callTool(r *http.Request, tool mcpTool, args map[string]any) (any, error) {
	action, _ := args["action"].(string)
	if action == "" && len(tool.actions) == 1 {
		for name := range tool.actions {
			action = name
		}
	}
	if _, ok := tool.actions[action]; !ok {
		return nil, fmt.Errorf("invalid action for %s", tool.name)
	}
	if args == nil {
		args = map[string]any{}
	}
	if nested, ok := args["body"].(map[string]any); ok {
		for k, v := range nested {
			if _, exists := args[k]; !exists {
				args[k] = v
			}
		}
		delete(args, "body")
	} else if args["body"] != nil {
		return nil, fmt.Errorf("body must be an object")
	}
	if result, handled, err := a.mcpSpecialQuery(r, tool, action, args); handled {
		return result, err
	}
	if tool.name == "cert_order_manage" && action == "add" && fmt.Sprint(args["aid"]) == "-1" {
		renameParameter(args, "privatekey", "private_key")
		name, _ := args["name"].(string)
		if name == "" {
			name = "手动导入证书"
		}
		return a.mcpQuery(r, "POST", "/certificates/import", nil, map[string]any{"name": name, "fullchain": args["fullchain"], "private_key": args["private_key"]})
	}
	if tool.name == "cert_order_manage" && action == "edit" && (args["fullchain"] != nil || args["privatekey"] != nil || args["private_key"] != nil) {
		id, _ := args["id"].(string)
		if !validResourceID(id) {
			return nil, fmt.Errorf("certificate id required")
		}
		renameParameter(args, "privatekey", "private_key")
		body := map[string]any{"fullchain": args["fullchain"], "private_key": args["private_key"], "version": args["version"]}
		if body["version"] == nil {
			o, err := a.Store.Object(r.Context(), id)
			if err != nil {
				return nil, fmt.Errorf("invalid certificate")
			}
			body["version"] = o.Version
		}
		return a.mcpQuery(r, "PUT", "/certificates/"+id+"/material", nil, body)
	}
	if tool.name == "record_manage" || tool.name == "record_query" {
		// Record tools also accept the original flat argument names.
		if args["body"] != nil {
			if _, ok := args["body"].(map[string]any); !ok {
				return nil, fmt.Errorf("body must be an object")
			}
		}
		delete(args, "body")
		if tool.name == "record_manage" {
			r = mcpBatchContext(r, action, args)
		}
		if err := recordArguments(action, args); err != nil {
			return nil, err
		}
	}
	if tool.name == "domain_manage" || tool.name == "domain_query" {
		if _, nested := args["query"].(map[string]any); nested && tool.name == "domain_query" && action == "list" {
			args = mcpQueryArgs(args)
		}
		renameParameter(args, "id", "domain_id")
		renameParameter(args, "aid", "account_id")
		renameParameter(args, "thirdid", "provider_domain_id")
		renameParameter(args, "alias", "name")
		renameParameter(args, "is_hide", "hidden")
		renameParameter(args, "is_sso", "quicklogin_enabled")
		renameParameter(args, "is_notice", "expiry_notice_enabled")
		if err := a.mcpDomainCategory(r, args, action == "list"); err != nil {
			return nil, err
		}
		if expire, ok := args["expiretime"]; ok {
			if expire == "" {
				args["expires_at"] = nil
			} else {
				raw, ok := expire.(string)
				if !ok {
					return nil, fmt.Errorf("invalid expiretime")
				}
				var site struct{ Timezone string }
				zone := "Asia/Shanghai"
				if a.Store.Setting(r.Context(), "site", &site) == nil && site.Timezone != "" {
					zone = site.Timezone
				}
				loc, err := time.LoadLocation(zone)
				if err != nil {
					return nil, fmt.Errorf("invalid instance timezone")
				}
				date, err := time.ParseInLocation("2006-01-02 15:04:05", raw, loc)
				if err != nil {
					date, err = time.Parse(time.RFC3339, raw)
				}
				if err != nil {
					return nil, fmt.Errorf("expiretime must be Y-m-d H:i:s or RFC3339")
				}
				args["expires_at"] = date.UTC().Format(time.RFC3339)
			}
			delete(args, "expiretime")
		}
		if action == "add" {
			if args["method"] != nil {
				switch fmt.Sprint(args["method"]) {
				case "0":
				case "1":
					args["create"] = true
				default:
					return nil, fmt.Errorf("invalid domain method")
				}
			}
			delete(args, "method")
			delete(args, "recordcount")
		}
		if notice, ok := args["expiry_notice_enabled"]; ok && action == "batch_set_notice" {
			args["is_notice"] = notice
			delete(args, "expiry_notice_enabled")
		}
		if action == "update_date" && args["body"] == nil && args["expires_at"] == nil && args["registered_at"] == nil && args["expiry_notice_enabled"] == nil {
			action = "refresh_expire"
		}
	}
	if tool.name == "dns_account_manage" {
		renameParameter(args, "id", "account_id")
		if action == "add" {
			renameParameter(args, "type", "provider")
			setDefault(args, "name", args["provider"])
		} else {
			delete(args, "type")
			delete(args, "provider")
		}
	}
	if tool.name == "cert_account_query" || tool.name == "cert_account_manage" {
		if fmt.Sprint(args["deploy"]) == "1" || args["deploy"] == true {
			if action == "list" {
				action = "deploy_accounts"
			} else {
				action = "deploy_account_" + action
			}
		}
		delete(args, "deploy")
	}
	if tool.name == "record_manage" && args["batch_action"] == "group" && action == "batch" {
		action = "set_group"
		delete(args, "batch_action")
	}
	if action == "process" && args["reset"] == true {
		result, err := a.callTool(r, tool, map[string]any{"action": "reset", "id": args["id"]})
		if err != nil || result.(map[string]any)["isError"] == true {
			return result, err
		}
	}
	domainBatch := tool.name == "domain_manage" && (strings.HasPrefix(action, "batch_") || action == "set_category" || (action == "refresh_expire" && args["ids"] != nil))
	if domainBatch || (action == "batch" && tool.name != "record_manage") {
		return a.mcpBatch(r, tool, action, args)
	}
	switch action {
	case "weight_update":
		if args["weights"] != nil || args["enabled"] != nil {
			return a.mcpWeights(r, tool, args)
		}
	case "set_active":
		active, ok := args["active"].(bool)
		if !ok {
			return nil, fmt.Errorf("active must be boolean")
		}
		action = map[bool]string{true: "resume", false: "pause"}[active]
	case "set_auto":
		return a.mcpObjectChange(r, tool, args, "auto_renew", "isauto")
	case "edit_by_name":
		return a.mcpRecordChange(r, tool, args)
	case "clean_logs":
		return a.mcpCleanLogs(r, args)
	}
	method, path, ok := strings.Cut(tool.actions[action], " ")
	if !ok {
		return nil, fmt.Errorf("invalid action for %s", tool.name)
	}
	delete(args, "action")
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if !strings.HasPrefix(part, "{") {
			continue
		}
		key := strings.Trim(part, "{}")
		value, _ := args[key].(string)
		if value == "" || value == "." || value == ".." || strings.ContainsAny(value, "/?#%\\\x00") {
			return nil, fmt.Errorf("invalid or missing %s", key)
		}
		parts[i] = url.PathEscape(value)
		delete(args, key)
	}
	body, hasBody := args["body"].(map[string]any)
	query, hasQuery := args["query"].(map[string]any)
	if (args["body"] != nil && !hasBody) || (args["query"] != nil && !hasQuery) {
		return nil, fmt.Errorf("body and query must be objects")
	}
	delete(args, "body")
	delete(args, "query")
	if method == "GET" || method == "DELETE" {
		if !hasQuery {
			query = args
		}
	} else if !hasBody {
		body = args
	}
	if method == "GET" {
		renameParameter(query, "kw", "search")
		renameParameter(query, "keyword", "search")
		renameParameter(query, "pagesize", "page_size")
		if err := mcpListArguments(tool.name, query); err != nil {
			return nil, err
		}
	}
	if tool.name == "cf_hostname_manage" && body != nil {
		if err := mcpHostnameArguments(action, body); err != nil {
			return nil, err
		}
	}
	if tool.name == "cf_tunnel_manage" && strings.HasPrefix(action, "public_hostname_") && body["config"] == nil {
		current, err := a.mcpREST(r, "GET", parts, nil, nil)
		if err != nil {
			return nil, err
		}
		if current.Code != http.StatusOK {
			return toolResult(json.RawMessage(current.Body.Bytes()), true), nil
		}
		body, err = mcpIngress(action, body, current.Body.Bytes())
		if err != nil {
			return nil, err
		}
	}
	if tool.name == "record_manage" {
		if strings.HasPrefix(action, "batch") && body["domain_ids"] == nil && args["domain_id"] != nil {
			body["domain_ids"] = []any{args["domain_id"]}
			delete(body, "domain_id")
		}
		if (action == "add" || action == "update") && body["enabled"] == nil {
			body["enabled"] = true
		}
		if action == "set_status" {
			if _, ok := body["enabled"].(bool); !ok {
				return nil, fmt.Errorf("enabled is required")
			}
		}
		switch action {
		case "batch_add":
			body["operation"] = "create"
		case "batch_edit":
			body["operation"] = "update"
		}
	}
	if strings.HasPrefix(path, "/objects/") && (method == "POST" || method == "PATCH") && !strings.Contains(path, "/actions/") && body["data"] == nil {
		if err := a.objectArguments(r, strings.Split(path, "/")[2], parts, body); err != nil {
			return nil, err
		}
	}
	out, err := a.mcpREST(r, method, parts, query, body)
	if err != nil {
		return nil, err
	}
	if tool.name == "cf_hostname_manage" && strings.HasPrefix(action, "batch_") && out.Code == 200 {
		var batch struct{ Failed int }
		if json.Unmarshal(out.Body.Bytes(), &batch) == nil && batch.Failed > 0 {
			return toolResult(json.RawMessage(out.Body.Bytes()), true), nil
		}
	}
	if tool.name == "list_provider_types" && out.Code == 200 {
		var catalog struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(out.Body.Bytes(), &catalog); err != nil {
			return nil, fmt.Errorf("invalid provider response")
		}
		filtered := []map[string]any{}
		for _, item := range catalog.Items {
			if category, _ := query["category"].(string); category != "" && item["category"] != category {
				continue
			}
			if kind, _ := query["type"].(string); kind != "" && item["id"] != kind {
				continue
			}
			filtered = append(filtered, item)
		}
		return toolResult(map[string]any{"items": filtered}, false), nil
	}
	return toolResult(json.RawMessage(out.Body.Bytes()), out.Code >= 400), nil
}

func (a *API) mcpREST(r *http.Request, method string, parts []string, query, body map[string]any) (*httptest.ResponseRecorder, error) {
	values := url.Values{}
	for key, value := range query {
		values.Set(key, fmt.Sprint(value))
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	// Start a fresh chi context and run the same authentication, locks, audit and validation as REST.
	ctx := context.WithValue(r.Context(), chi.RouteCtxKey, (*chi.Context)(nil))
	req, err := http.NewRequestWithContext(ctx, method, "/api/v1"+strings.Join(parts, "/"), bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("invalid parameters")
	}
	req.URL.RawQuery = values.Encode()
	req.Header.Set("Authorization", r.Header.Get("Authorization"))
	for _, header := range []string{"Cookie", "X-CSRF-Token", "Origin", "Referer"} {
		if value := r.Header.Get(header); value != "" {
			req.Header.Set(header, value)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = r.RemoteAddr
	out := httptest.NewRecorder()
	a.Router.ServeHTTP(out, req)
	if !json.Valid(out.Body.Bytes()) {
		return nil, fmt.Errorf("invalid API response")
	}
	return out, nil
}

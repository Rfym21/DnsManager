package httpapi

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func renameParameter(args map[string]any, from, to string) {
	if v, ok := args[from]; ok {
		if _, exists := args[to]; !exists {
			args[to] = v
		}
		delete(args, from)
	}
}

// Domains store the displayed category name, while the MCP alias cid carries an object ID.
func (a *API) mcpDomainCategory(r *http.Request, args map[string]any, listing bool) error {
	raw, exists := args["cid"]
	if !exists {
		return nil
	}
	delete(args, "cid")
	if _, native := args["category"]; native {
		return nil
	}
	if raw == "0" || raw == json.Number("0") {
		if listing {
			// An empty native category filter means all categories.
			args["cid"] = "0"
		} else {
			args["category"] = ""
		}
		return nil
	}
	id, ok := raw.(string)
	if !ok || !validResourceID(id) {
		return fmt.Errorf("invalid category id")
	}
	category, err := a.Store.Object(r.Context(), id)
	if err != nil || category.Kind != "categories" {
		return fmt.Errorf("invalid category id")
	}
	var data struct{ Name string }
	if err := json.Unmarshal(category.Data, &data); err != nil {
		return fmt.Errorf("invalid category data")
	}
	if data.Name == "" {
		data.Name = category.Name
	}
	args["category"] = data.Name
	return nil
}

// objectArguments translates flat tool calls into the normal versioned resource input.
func (a *API) objectArguments(r *http.Request, kind string, parts []string, body map[string]any) error {
	name, _ := body["name"].(string)
	active, provided := body["active"].(bool)
	if body["active"] != nil && !provided {
		return fmt.Errorf("active must be boolean")
	}
	if !provided {
		active = true
	}
	version := body["version"]
	domain := body["domain_id"]
	var currentData map[string]any
	if len(parts) == 4 {
		current, err := a.Store.Object(r.Context(), parts[3])
		if err != nil || current.Kind != kind {
			return fmt.Errorf("invalid resource")
		}
		if name == "" {
			name = current.Name
		}
		if !provided {
			active = current.Active
		}
		if version == nil {
			version = current.Version
		}
		if domain == nil && current.DomainID != "" {
			domain = current.DomainID
		}
		decoder := json.NewDecoder(strings.NewReader(string(current.Data)))
		decoder.UseNumber()
		if err = decoder.Decode(&currentData); err != nil {
			return fmt.Errorf("invalid resource configuration")
		}
	}
	if err := a.legacyObjectArguments(r, kind, body, currentData, &domain, &name); err != nil {
		return err
	}
	if remark, ok := body["remark"].(string); ok {
		if kind != "categories" {
			name = remark
			delete(body, "remark")
		}
	}
	for _, key := range []string{"config", "target", "source_config"} {
		if incoming, ok := body[key].(map[string]any); ok {
			if old, ok := currentData[key].(map[string]any); ok {
				merged := map[string]any{}
				for k, v := range old {
					merged[k] = v
				}
				for k, v := range incoming {
					merged[k] = v
				}
				body[key] = merged
			}
		}
	}
	delete(body, "active")
	delete(body, "version")
	delete(body, "domain_id")
	if kind != "categories" && kind != "monitors" {
		delete(body, "name")
	}
	switch kind {
	case "certificates":
		renameParameter(body, "aid", "account_id")
		renameParameter(body, "keytype", "key_type")
		renameParameter(body, "keysize", "key_size")
		renameParameter(body, "privatekey", "private_key")
		renameParameter(body, "isauto", "auto_renew")
		if algorithm, ok := body["key_type"].(string); ok {
			switch strings.ToUpper(algorithm) {
			case "RSA":
				body["key_type"] = "rsa"
			case "ECC", "ECDSA":
				body["key_type"] = "ecdsa"
			}
		}
		if fmt.Sprint(body["account_id"]) == "-1" {
			body["account_id"] = ""
		}
		if raw, ok := body["key_size"].(string); ok {
			size, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("invalid key size")
			}
			body["key_size"] = size
		}
		if domains, ok := body["domains"].([]any); ok && len(domains) > 0 && name == "" {
			name, _ = domains[0].(string)
		}
	case "issuer_accounts", "deploy_accounts":
		renameParameter(body, "type", "provider")
		if name == "" {
			name, _ = body["provider"].(string)
		}
	case "deployments":
		renameParameter(body, "aid", "account_id")
		renameParameter(body, "oid", "certificate_id")
		renameParameter(body, "config", "target")
		if target, ok := body["target"].(map[string]any); ok {
			if old, ok := currentData["target"].(map[string]any); ok {
				for key, value := range old {
					if _, exists := target[key]; !exists {
						target[key] = value
					}
				}
			}
		}
		if name == "" {
			name, _ = body["remark"].(string)
		}
		if name == "" {
			name, _ = body["certificate_id"].(string)
		}
	case "delegations":
		if name == "" {
			name, _ = body["domain"].(string)
		}
	}
	data := map[string]any{}
	for key, v := range body {
		data[key] = v
	}
	clear(body)
	body["name"], body["data"], body["active"] = name, data, active
	if version != nil {
		body["version"] = version
	}
	if domain != nil {
		body["domain_id"] = domain
	}
	return nil
}

func recordArguments(action string, args map[string]any) error {
	renameParameter(args, "rr", "name")
	renameParameter(args, "subdomain", "name")
	renameParameter(args, "mx", "priority")
	if action == "add" || action == "update" {
		renameParameter(args, "proxy", "proxied")
	}
	delete(args, "recordinfo")
	if action == "add" || action == "update" {
		if args["ttl"] == nil {
			args["ttl"] = 600
		}
		if args["type"] == "MX" && args["priority"] == nil {
			args["priority"] = 1
		}
	}
	if id, ok := args["recordid"]; ok {
		args["record_id"] = id
		delete(args, "recordid")
	}
	if args["status"] != nil {
		switch fmt.Sprint(args["status"]) {
		case "true", "1":
			args["enabled"] = true
		case "false", "0":
			args["enabled"] = false
		default:
			return fmt.Errorf("invalid status")
		}
		delete(args, "status")
	}
	if action == "batch" || action == "batch_edit" {
		if err := normalizeBatchRows(args); err != nil {
			return err
		}
	}
	if action == "batch" && args["batch_action"] == "group" {
		rows, _ := args["records"].([]any)
		ids := []string{}
		for _, raw := range rows {
			row, _ := raw.(map[string]any)
			id, _ := row["id"].(string)
			if id == "" {
				id, _ = row["RecordId"].(string)
			}
			if id == "" {
				return fmt.Errorf("record id required")
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			return fmt.Errorf("records required")
		}
		args["record_ids"] = ids
		renameParameter(args, "groupid", "group_id")
		delete(args, "records")
		return nil
	}
	if action == "batch" && args["batch_action"] != nil {
		args["operation"] = map[string]string{"open": "enable", "pause": "disable", "remark": "remark", "delete": "delete"}[fmt.Sprint(args["batch_action"])]
		delete(args, "batch_action")
	}
	if action != "batch_add" || args["record"] == nil {
		return nil
	}
	raw, ok := args["record"].(string)
	if !ok {
		return fmt.Errorf("record must be text")
	}
	var records []map[string]any
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 2 {
			return fmt.Errorf("record needs a name and value")
		}
		typ, _ := args["type"].(string)
		if typ == "" {
			typ = "CNAME"
			if ip := net.ParseIP(fields[1]); ip != nil {
				typ = "AAAA"
				if ip.To4() != nil {
					typ = "A"
				}
			}
		}
		record := map[string]any{"name": fields[0], "type": typ, "value": strings.Join(fields[1:], " "), "enabled": true, "ttl": 300}
		for _, key := range []string{"line", "ttl", "remark", "priority"} {
			if value, ok := args[key]; ok {
				record[key] = value
			}
		}
		if proxy, ok := args["proxy"].(bool); ok {
			record["proxied"] = proxy
		}
		records = append(records, record)
	}
	for _, key := range []string{"record", "type", "line", "ttl", "remark", "priority", "proxy"} {
		delete(args, key)
	}
	args["records"] = records
	return nil
}

func normalizeBatchRows(args map[string]any) error {
	rows, ok := args["records"].([]any)
	if !ok {
		return nil
	}
	for _, raw := range rows {
		row, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("invalid record")
		}
		for key, field := range map[string]string{"RecordId": "id", "Name": "name", "Value": "value", "Type": "type", "Line": "line", "MX": "priority", "TTL": "ttl", "Remark": "remark", "Weight": "weight"} {
			renameParameter(row, key, field)
		}
		if status, ok := row["Status"]; ok {
			row["enabled"] = fmt.Sprint(status) == "1" || status == true
			delete(row, "Status")
		}
		if args["batch_action"] == "remark" {
			row["remark"] = args["remark"]
		}
		switch args["edit_type"] {
		case "line":
			row["line"] = args["line"]
		case "value":
			row["type"], row["value"] = args["type"], args["value"]
			delete(row, "values")
		case nil:
		default:
			return fmt.Errorf("invalid edit_type")
		}
	}
	for _, key := range []string{"edit_type", "type", "value", "line", "remark"} {
		delete(args, key)
	}
	return nil
}

func toolResult(data any, failed bool) map[string]any {
	encoded, _ := json.Marshal(data)
	return map[string]any{"content": []map[string]string{{"type": "text", "text": string(encoded)}}, "structuredContent": json.RawMessage(encoded), "isError": failed}
}

func (a *API) mcpObjectChange(r *http.Request, tool mcpTool, args map[string]any, key, field string) (any, error) {
	id, _ := args["id"].(string)
	if id == "" {
		return nil, fmt.Errorf("id required")
	}
	if key == "auto_renew" {
		if _, ok := args[field].(bool); !ok {
			return nil, fmt.Errorf("isauto must be boolean")
		}
	}
	obj, err := a.Store.Object(r.Context(), id)
	if err != nil || tool.actions["edit"] != "PATCH /objects/"+obj.Kind+"/{id}" {
		return nil, fmt.Errorf("invalid resource")
	}
	return a.callTool(r, tool, map[string]any{"action": "edit", "id": id, "body": map[string]any{"name": obj.Name, "active": obj.Active, "version": obj.Version, "data": map[string]any{key: args[field]}}})
}

func (a *API) mcpBatch(r *http.Request, tool mcpTool, action string, args map[string]any) (any, error) {
	items, _ := args["ids"].([]any)
	if action == "batch_add" {
		items, _ = args["domains"].([]any)
	}
	if len(items) == 0 || len(items) > 200 {
		return nil, fmt.Errorf("batch requires 1–200 items")
	}
	act, _ := args["act"].(string)
	operation := map[string]string{"open": "resume", "close": "pause", "delete": "del", "retry": "execute", "reset": "reset"}[act]
	if action == "batch" && tool.actions[operation] == "" && !(act == "cert" && tool.name == "cert_deploy_manage") {
		return nil, fmt.Errorf("unsupported batch act")
	}
	// Reject malformed batches before submitting any changes.
	for _, item := range items {
		if action == "batch_add" {
			if _, ok := item.(map[string]any); !ok {
				return nil, fmt.Errorf("domains must contain objects")
			}
		} else if id, ok := item.(string); !ok || id == "" {
			return nil, fmt.Errorf("invalid resource id")
		}
	}
	results := []any{}
	failed := false
	for _, item := range items {
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		id, _ := item.(string)
		input := map[string]any{"action": operation, "id": id}
		switch action {
		case "batch_add":
			row := item.(map[string]any)
			id, _ = row["name"].(string)
			renameParameter(row, "id", "provider_domain_id")
			delete(row, "recordcount")
			if row["account_id"] == nil {
				row["account_id"] = args["account_id"]
			}
			input = map[string]any{"action": "add", "body": row}
		case "refresh_expire":
			input = map[string]any{"action": "refresh_expire", "domain_id": id}
		case "batch_del":
			input = map[string]any{"action": "del", "domain_id": id}
		case "batch_set_notice":
			value, ok := args["is_notice"].(bool)
			if !ok {
				return nil, fmt.Errorf("is_notice required")
			}
			input = map[string]any{"action": "update_date", "domain_id": id, "expiry_notice_enabled": value}
		case "batch_remark", "set_category":
			key := map[string]string{"batch_remark": "remark", "set_category": "category"}[action]
			value, ok := args[key].(string)
			if !ok {
				return nil, fmt.Errorf("%s required", key)
			}
			input = map[string]any{"action": "edit", "domain_id": id, key: value}
		}
		var result any
		var err error
		if action == "batch" && act == "cert" {
			input["certid"] = args["certid"]
			result, err = a.mcpObjectChange(r, tool, input, "certificate_id", "certid")
		} else {
			result, err = a.callTool(r, tool, input)
		}
		if err != nil {
			results = append(results, map[string]any{"id": id, "error": err.Error()})
			failed = true
			continue
		}
		response := result.(map[string]any)
		failed = failed || response["isError"] == true
		results = append(results, map[string]any{"id": id, "result": response["structuredContent"]})
	}
	return toolResult(map[string]any{"items": results}, failed), nil
}

func (a *API) mcpRecordChange(r *http.Request, tool mcpTool, args map[string]any) (any, error) {
	domain, _ := args["domain_id"].(string)
	name, _ := args["name"].(string)
	kind, _ := args["type"].(string)
	value, _ := args["value"].(string)
	if domain == "" || name == "" || kind == "" || value == "" {
		return nil, fmt.Errorf("domain_id, name, type, value required")
	}
	if ok, err := a.Store.CanDomain(r.Context(), principal(r), domain, "dns:read"); err != nil || !ok {
		return nil, fmt.Errorf("domain read permission required")
	}
	if ok, err := a.Store.CanDomain(r.Context(), principal(r), domain, "dns:write"); err != nil || !ok {
		return nil, fmt.Errorf("domain write permission required")
	}
	d, err := a.Store.Domain(r.Context(), domain)
	if err != nil {
		return nil, fmt.Errorf("invalid domain")
	}
	account, err := a.Store.Account(r.Context(), d.AccountID)
	if err != nil {
		return nil, fmt.Errorf("invalid account")
	}
	provider, err := a.DNSFactory(account.Provider, account.Config, d.ProviderDomainID, d.ASCIIName)
	if err != nil {
		return nil, fmt.Errorf("invalid provider")
	}
	req := recordChangeRequest{Name: name, Type: strings.ToUpper(kind), Value: value}
	if ttl, ok := args["ttl"]; ok {
		req.TTL, err = intArgument(ttl)
		if err != nil {
			return nil, err
		}
	}
	if mx, ok := args["priority"]; ok {
		n, e := intArgument(mx)
		if e != nil {
			return nil, e
		}
		req.Priority = &n
	}
	records, err := planRecordChange(r.Context(), provider, d.ASCIIName, req)
	if err != nil {
		return nil, err
	}
	return a.callTool(r, tool, map[string]any{"action": "batch_edit", "domain_ids": []string{domain}, "records": records})
}

func (a *API) mcpCleanLogs(r *http.Request, args map[string]any) (any, error) {
	days, ok := args["days"].(json.Number)
	n, err := days.Int64()
	if !ok || err != nil || n < 1 || n > 36500 {
		return nil, fmt.Errorf("days must be between 1 and 36500")
	}
	objects, err := a.Store.Objects(r.Context(), "monitors")
	if err != nil {
		return nil, err
	}
	items := []map[string]any{}
	failed := 0
	before := time.Now().UTC().AddDate(0, 0, -int(n))
	for _, o := range objects {
		out, e := a.mcpREST(r, "DELETE", []string{"", "objects", "monitors", o.ID, "history"}, nil, map[string]any{"before": before})
		item := map[string]any{"id": o.ID}
		if e != nil {
			item["error"] = "cleanup failed"
			failed++
		} else {
			item["result"] = json.RawMessage(out.Body.Bytes())
			if out.Code >= 400 {
				failed++
			}
		}
		items = append(items, item)
	}
	return toolResult(map[string]any{"items": items, "failed": failed, "before": before}, failed > 0), nil
}

// mcpIngress builds a versioned change for a single hostname and path.
func mcpIngress(action string, args map[string]any, raw []byte) (map[string]any, error) {
	var current struct {
		Config  map[string]any
		Version string
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if decoder.Decode(&current) != nil || current.Config == nil || current.Version == "" {
		return nil, fmt.Errorf("invalid tunnel configuration")
	}
	if version, ok := args["version"]; ok && version != current.Version {
		return nil, fmt.Errorf("tunnel configuration changed")
	}
	host, err := cfNormalizeHostname(cfString(args["hostname"]), false)
	if err != nil {
		return nil, err
	}
	path, ok := args["path"].(string)
	if !ok && args["path"] != nil {
		return nil, fmt.Errorf("invalid path")
	}
	path = strings.TrimSpace(path)
	service := strings.TrimSpace(cfString(args["service"]))
	remove := action == "public_hostname_delete"
	if !remove && service == "" {
		return nil, fmt.Errorf("service required")
	}
	rows, ok := current.Config["ingress"].([]any)
	if !ok && current.Config["ingress"] != nil {
		return nil, fmt.Errorf("invalid ingress")
	}
	next := []any{}
	var fallback map[string]any
	found := false
	for i, raw := range rows {
		row := cfObject(raw)
		if row == nil {
			return nil, fmt.Errorf("invalid ingress rule")
		}
		name := cfString(row["hostname"])
		if name == "" && i == len(rows)-1 {
			fallback = row
			continue
		}
		if strings.EqualFold(strings.TrimSuffix(name, "."), host) && strings.TrimSpace(cfString(row["path"])) == path {
			found = true
			if remove {
				continue
			}
			row["service"] = service
		}
		next = append(next, row)
	}
	if !found {
		if remove {
			return nil, fmt.Errorf("hostname and path not found")
		}
		row := map[string]any{"hostname": host, "service": service}
		if path != "" {
			row["path"] = path
		}
		next = append(next, row)
	}
	if fallback == nil {
		fallback = map[string]any{"service": "http_status:404"}
	}
	return map[string]any{"config": map[string]any{"ingress": append(next, fallback)}, "version": current.Version, "sync_dns": !remove}, nil
}

func mcpHostnameArguments(action string, body map[string]any) error {
	if strings.HasPrefix(action, "batch_") {
		body["action"] = strings.TrimPrefix(action, "batch_")
		renameParameter(body, "hostname_ids", "ids")
	}
	method, tls := body["ssl_method"], body["min_tls_version"]
	delete(body, "ssl_method")
	delete(body, "min_tls_version")
	if method == nil && tls == nil {
		return nil
	}
	if body["ssl"] != nil {
		return fmt.Errorf("provide ssl or flat TLS settings, not both")
	}
	ssl := map[string]any{}
	if action == "add" || action == "batch_add" {
		ssl["type"] = "dv"
		ssl["method"] = "txt"
		ssl["settings"] = map[string]any{"min_tls_version": "1.2"}
	}
	if method != nil && method != "" {
		ssl["method"] = method
	}
	if tls != nil && tls != "" {
		ssl["settings"] = map[string]any{"min_tls_version": tls}
	}
	if len(ssl) > 0 {
		body["ssl"] = ssl
	}
	return cfValidateSSL(ssl)
}

// Validate the full weight map before enabling a group or writing any weights.
func (a *API) mcpWeights(r *http.Request, tool mcpTool, args map[string]any) (any, error) {
	enabled, ok := args["enabled"].(bool)
	domain, _ := args["domain_id"].(string)
	name, _ := args["name"].(string)
	typ, _ := args["type"].(string)
	line, _ := args["line"].(string)
	if !ok || domain == "" || name == "" || typ == "" || line == "" {
		return nil, fmt.Errorf("domain_id, subdomain, type, line and status required")
	}
	weights, _ := args["weights"].(map[string]any)
	if enabled && (len(weights) == 0 || len(weights) > 200) {
		return nil, fmt.Errorf("weights requires 1–200 records")
	}
	ids := make([]string, 0, len(weights))
	for id, v := range weights {
		n, err := strconv.Atoi(fmt.Sprint(v))
		if strings.TrimSpace(id) == "" || err != nil || n < 0 || n > 100 {
			return nil, fmt.Errorf("invalid record id or weight (0–100)")
		}
		weights[id] = n
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if !strings.EqualFold(typ, "CNAME") || !enabled {
		result, err := a.callTool(r, tool, map[string]any{"action": "weight_status", "domain_id": domain, "name": name, "type": typ, "line": line, "enabled": enabled})
		if err != nil || !enabled || result.(map[string]any)["isError"] == true {
			return result, err
		}
	}
	results := make([]any, 0, len(ids))
	failed := false
	for _, id := range ids {
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		result, err := a.callTool(r, tool, map[string]any{"action": "weight_update", "domain_id": domain, "record_id": id, "weight": weights[id]})
		if err != nil {
			return nil, err
		}
		response := result.(map[string]any)
		failed = failed || response["isError"] == true
		results = append(results, map[string]any{"record_id": id, "result": response["structuredContent"]})
	}
	return toolResult(map[string]any{"items": results}, failed), nil
}

package httpapi

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func (a *API) mcpQuery(r *http.Request, method, path string, query, body map[string]any) (any, error) {
	out, err := a.mcpREST(r, method, strings.Split(path, "/"), query, body)
	if err != nil {
		return nil, err
	}
	failed := out.Code >= 400
	if !failed {
		var result struct{ Failed int }
		json.Unmarshal(out.Body.Bytes(), &result)
		failed = result.Failed > 0
	}
	return toolResult(json.RawMessage(out.Body.Bytes()), failed), nil
}

func mcpQueryArgs(args map[string]any) map[string]any {
	result := map[string]any{}
	for k, v := range args {
		if k != "action" && k != "body" && k != "query" {
			result[k] = v
		}
	}
	if nested, ok := args["query"].(map[string]any); ok {
		for k, v := range nested {
			result[k] = v
		}
	}
	renameParameter(result, "kw", "search")
	renameParameter(result, "pagesize", "page_size")
	return result
}

// mcpSpecialQuery implements actions whose upstream result is more than a
// generic resource response. Sensitive exports still enter the REST handler.
func (a *API) mcpSpecialQuery(r *http.Request, tool mcpTool, action string, args map[string]any) (any, bool, error) {
	query := mcpQueryArgs(args)
	if tool.name == "domain_query" && action == "info" {
		id, _ := args["domain_id"].(string)
		if id == "" {
			id, _ = args["id"].(string)
		}
		if !validResourceID(id) {
			return nil, true, fmt.Errorf("domain id required")
		}
		result := map[string]any{}
		for _, path := range []string{"/domains/" + id, "/domains/" + id + "/capabilities", "/domains/" + id + "/dates"} {
			out, err := a.mcpREST(r, "GET", strings.Split(path, "/"), nil, nil)
			if err != nil {
				return nil, true, err
			}
			if out.Code >= 400 {
				return toolResult(json.RawMessage(out.Body.Bytes()), true), true, nil
			}
			var fields map[string]any
			if json.Unmarshal(out.Body.Bytes(), &fields) != nil {
				return nil, true, fmt.Errorf("invalid domain response")
			}
			for k, v := range fields {
				result[k] = v
			}
		}
		if args["loginurl"] == true {
			out, err := a.mcpREST(r, "POST", []string{"", "domains", id, "login-links"}, nil, map[string]any{})
			if err != nil {
				return nil, true, err
			}
			if out.Code >= 400 {
				return toolResult(json.RawMessage(out.Body.Bytes()), true), true, nil
			}
			result["login_link"] = json.RawMessage(out.Body.Bytes())
		}
		return toolResult(result, false), true, nil
	}
	if tool.name == "dmonitor_query" {
		if action == "overview" {
			result, err := a.mcpQuery(r, "GET", "/monitors/overview", query, nil)
			return result, true, err
		}
		if action == "logs" {
			id, _ := args["id"].(string)
			if !validResourceID(id) {
				return nil, true, fmt.Errorf("monitor id required")
			}
			if value, ok := query["log_action"]; ok {
				switch fmt.Sprint(value) {
				case "0":
				case "1":
					query["outcome"] = "failure"
				case "2":
					query["outcome"] = "recovery"
				default:
					return nil, true, fmt.Errorf("invalid log_action")
				}
				delete(query, "log_action")
			}
			delete(query, "id")
			result, err := a.mcpQuery(r, "GET", "/objects/monitors/"+id+"/history", query, nil)
			return result, true, err
		}
		if action == "info" {
			id, _ := args["id"].(string)
			if !validResourceID(id) {
				return nil, true, fmt.Errorf("monitor id required")
			}
			obj, err := a.Store.Object(r.Context(), id)
			if err != nil || obj.Kind != "monitors" {
				return nil, true, fmt.Errorf("invalid monitor")
			}
			out, err := a.mcpREST(r, "GET", []string{"", "monitors", "overview"}, map[string]any{"id": id}, nil)
			if err != nil {
				return nil, true, err
			}
			if out.Code >= 400 {
				return toolResult(json.RawMessage(out.Body.Bytes()), true), true, nil
			}
			var stats struct{ Items []map[string]any }
			if json.Unmarshal(out.Body.Bytes(), &stats) != nil || len(stats.Items) != 1 {
				return nil, true, fmt.Errorf("invalid overview")
			}
			obj.Data = redactJSON(obj.Data)
			result := stats.Items[0]
			result["object"] = obj
			return toolResult(result, false), true, nil
		}
	}
	if tool.name == "optimizeip_query" && action == "api_balance" && args["id"] != nil {
		id, _ := args["id"].(string)
		if !validResourceID(id) {
			return nil, true, fmt.Errorf("invalid task id")
		}
		result, err := a.mcpQuery(r, "POST", "/objects/optimizations/"+id+"/actions/quota", nil, map[string]any{})
		return result, true, err
	}
	if tool.name == "optimizeip_query" && action == "api_balance" {
		result, err := a.mcpQuery(r, "GET", "/optimizations/quotas", query, nil)
		return result, true, err
	}
	if action == "show_log" {
		renameParameter(args, "processid", "job_id")
		if args["job_id"] == nil {
			id, _ := args["id"].(string)
			if !validResourceID(id) {
				return nil, true, fmt.Errorf("id or processid required")
			}
			object, err := a.Store.Object(r.Context(), id)
			if err != nil {
				return nil, true, fmt.Errorf("invalid resource")
			}
			if tool.actions["get"] != "GET /objects/"+object.Kind+"/{id}" {
				return nil, true, fmt.Errorf("resource kind mismatch")
			}
			var jobID string
			if err = a.Store.DB.QueryRowContext(r.Context(), "SELECT id FROM jobs WHERE resource_id=? ORDER BY created_at DESC,id DESC LIMIT 1", id).Scan(&jobID); err != nil {
				if err == sql.ErrNoRows {
					return toolResult(map[string]any{"items": []any{}}, false), true, nil
				}
				return nil, true, err
			}
			args["job_id"] = jobID
		}
		jobID, _ := args["job_id"].(string)
		if !validResourceID(jobID) {
			return nil, true, fmt.Errorf("invalid processid")
		}
		job, err := a.Store.Job(r.Context(), jobID)
		if err != nil {
			return nil, true, fmt.Errorf("invalid processid")
		}
		if job.ResourceID != "" {
			object, e := a.Store.Object(r.Context(), job.ResourceID)
			if e != nil || tool.actions["get"] != "GET /objects/"+object.Kind+"/{id}" {
				return nil, true, fmt.Errorf("process kind mismatch")
			}
		}
		delete(args, "id")
	}
	if tool.name == "cert_order_query" && action == "get" {
		id, _ := args["id"].(string)
		if !validResourceID(id) {
			return nil, true, fmt.Errorf("certificate id required")
		}
		out, err := a.mcpREST(r, "GET", []string{"", "objects", "certificates", id}, nil, nil)
		if err != nil {
			return nil, true, err
		}
		if out.Code >= 400 {
			return toolResult(json.RawMessage(out.Body.Bytes()), true), true, nil
		}
		var obj store.Object
		if err = json.Unmarshal(out.Body.Bytes(), &obj); err != nil {
			return nil, true, err
		}
		result := map[string]any{"object": obj, "domains": json.RawMessage("null")}
		var meta map[string]any
		json.Unmarshal(obj.Data, &meta)
		result["domains"] = meta["domains"]
		result["not_after"] = meta["not_after"]
		formats := []string{"crt", "key"}
		if args["include_pfx"] == true || fmt.Sprint(args["include_pfx"]) == "1" {
			formats = append(formats, "pfx")
		}
		for _, format := range formats {
			body := map[string]any{"format": format}
			if format == "pfx" {
				body["password"] = "123456"
			}
			out, err = a.mcpREST(r, "POST", []string{"", "certificates", id, "download"}, nil, body)
			if err != nil {
				return nil, true, err
			}
			if out.Code >= 400 {
				return toolResult(json.RawMessage(out.Body.Bytes()), true), true, nil
			}
			var download struct{ Content string }
			if json.Unmarshal(out.Body.Bytes(), &download) != nil {
				return nil, true, fmt.Errorf("invalid export response")
			}
			result[format] = download.Content
			if format == "pfx" {
				result["pfx_password"] = body["password"]
			}
		}
		return toolResult(result, false), true, nil
	}
	return nil, false, nil
}

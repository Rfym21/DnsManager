package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/dns-manager/dnsmgr/server/internal/automation"
)

func intArgument(v any) (int, error) {
	n, err := strconv.Atoi(fmt.Sprint(v))
	if err != nil {
		return 0, fmt.Errorf("expected integer")
	}
	return n, nil
}

func setDefault(m map[string]any, key string, value any) {
	if m[key] == nil {
		m[key] = value
	}
}

func legacyRecordInfo(raw any) (map[string]any, error) {
	data, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("recordinfo must be an object")
	}
	result := map[string]any{}
	for k, v := range data {
		result[k] = v
	}
	for from, to := range map[string]string{"RecordId": "id", "Name": "name", "Type": "type", "Value": "value", "Line": "line", "TTL": "ttl", "MX": "priority", "Weight": "weight", "Remark": "remark", "Proxied": "proxied"} {
		renameParameter(result, from, to)
	}
	if status, ok := result["Status"]; ok {
		result["enabled"] = fmt.Sprint(status) == "1" || status == true
		delete(result, "Status")
	}
	delete(result, "LineName")
	return result, nil
}

// legacyObjectArguments preserves omitted fields on edits and translates the
// upstream task forms into the same configuration accepted by REST.
func (a *API) legacyObjectArguments(r *http.Request, kind string, body, current map[string]any, domain *any, name *string) error {
	creating := current == nil
	legacyTask := body["did"] != nil || body["rr"] != nil || body["recordid"] != nil || body["recordinfo"] != nil
	get := func(key string) any {
		if value, ok := body[key]; ok {
			return value
		}
		return current[key]
	}
	if kind == "monitors" || kind == "schedules" || kind == "optimizations" {
		if did, ok := body["did"]; ok {
			if *domain == nil {
				*domain = did
			}
			delete(body, "did")
		}
	}
	if kind == "monitors" || kind == "schedules" {
		renameParameter(body, "recordid", "record_id")
		renameParameter(body, "rr", "name")
		if *name == "" {
			*name, _ = body["name"].(string)
		}
		if raw, ok := body["recordinfo"]; ok {
			record, err := legacyRecordInfo(raw)
			if err != nil {
				return err
			}
			delete(body, "recordinfo")
			if kind == "schedules" && body["record"] == nil {
				if record["type"] == nil {
					d, e := a.Store.Domain(r.Context(), fmt.Sprint(*domain))
					if e != nil {
						return fmt.Errorf("invalid schedule domain")
					}
					account, e := a.Store.Account(r.Context(), d.AccountID)
					if e != nil {
						return e
					}
					p, e := a.DNSFactory(account.Provider, account.Config, d.ProviderDomainID, d.ASCIIName)
					if e != nil {
						return e
					}
					id, _ := get("record_id").(string)
					found, e := p.GetRecord(r.Context(), id)
					if e != nil {
						return fmt.Errorf("cannot read bound record")
					}
					record["type"], record["name"] = found.Type, found.Name
				}
				if record["name"] == nil {
					record["name"] = body["name"]
				}
				body["record"] = record
			}
			if kind == "monitors" && record["value"] != nil {
				setDefault(body, "main_value", record["value"])
			}
		}
	}
	switch kind {
	case "monitors":
		legacy := legacyTask || body["type"] != nil || body["checktype"] != nil || body["frequency"] != nil || body["cycle"] != nil || body["checkurl"] != nil
		renameParameter(body, "frequency", "frequency_seconds")
		renameParameter(body, "timeout", "timeout_seconds")
		renameParameter(body, "tcpport", "port")
		renameParameter(body, "checkurl", "target")
		renameParameter(body, "cdn", "proxied")
		if v, ok := body["checktype"]; ok {
			n, e := intArgument(v)
			if e != nil || n < 0 || n > 2 {
				return fmt.Errorf("invalid checktype")
			}
			body["probe"] = []string{"icmp", "tcp", "http"}[n]
			delete(body, "checktype")
		}
		if v, ok := body["type"]; ok {
			n, e := intArgument(v)
			if e != nil || n < 0 || n > 3 {
				return fmt.Errorf("invalid monitor type")
			}
			body["mode"] = []string{"notify", "disable", "switch", "conditional"}[n]
			delete(body, "type")
		}
		if cycle, ok := body["cycle"]; ok {
			field := "failures"
			if get("mode") == "conditional" {
				field = "condition_threshold"
			}
			body[field] = cycle
			if field == "failures" {
				setDefault(body, "recoveries", cycle)
			}
			delete(body, "cycle")
		}
		if legacy && creating {
			for k, v := range map[string]any{"mode": "disable", "probe": "tcp", "port": 80, "frequency_seconds": 5, "timeout_seconds": 2, "failures": 3, "recoveries": 3} {
				setDefault(body, k, v)
			}
		}
		if legacy && (get("target") == nil || get("target") == "") {
			body["target"] = get("main_value")
		}
		if get("mode") == "conditional" && get("condition_ids") == nil {
			objects, e := a.Store.Objects(r.Context(), "monitors")
			if e != nil {
				return e
			}
			ids := []string{}
			for _, o := range objects {
				if o.DomainID != fmt.Sprint(*domain) {
					continue
				}
				var d automation.MonitorData
				if json.Unmarshal(o.Data, &d) == nil && d.Mode != "conditional" && (get("name") == nil || d.Name == get("name")) {
					ids = append(ids, o.ID)
				}
			}
			body["condition_ids"] = ids
		}
	case "schedules":
		if creating && legacyTask {
			setDefault(body, "operation", "update")
		}
		if v, ok := body["switchtype"]; ok {
			n, e := intArgument(v)
			if e != nil || n < 0 || n > 3 {
				return fmt.Errorf("invalid switchtype")
			}
			body["operation"] = []string{"update", "enable", "disable", "delete"}[n]
			delete(body, "switchtype")
		}
		if body["type"] != nil || body["switchtime"] != nil || body["cycle"] != nil || body["switchdate"] != nil {
			schedule := map[string]any{}
			if old, ok := current["schedule"].(map[string]any); ok {
				for k, v := range old {
					schedule[k] = v
				}
			}
			setDefault(schedule, "timezone", "Asia/Shanghai")
			if creating {
				var site struct{ Timezone string }
				if a.Store.Setting(r.Context(), "site", &site) == nil && site.Timezone != "" {
					schedule["timezone"] = site.Timezone
				}
			}
			setDefault(schedule, "missed_policy", "skip")
			if creating {
				setDefault(schedule, "mode", "once")
			}
			if v, ok := body["type"]; ok {
				n, e := intArgument(v)
				if e != nil || n < 0 || n > 1 {
					return fmt.Errorf("invalid schedule type")
				}
				if n == 0 {
					schedule["mode"] = "once"
				} else if schedule["mode"] == nil || schedule["mode"] == "once" {
					schedule["mode"] = "daily"
				}
			}
			delete(body, "type")
			if v, ok := body["cycle"]; ok && schedule["mode"] != "once" {
				n, e := intArgument(v)
				if e != nil || n < 0 || n > 2 {
					return fmt.Errorf("invalid cycle")
				}
				schedule["mode"] = []string{"daily", "weekly", "monthly"}[n]
			}
			delete(body, "cycle")
			if v, ok := body["switchdate"]; ok {
				n, e := intArgument(v)
				if e != nil {
					return e
				}
				if schedule["mode"] == "weekly" {
					schedule["weekday"] = n
				} else {
					schedule["monthday"] = n
				}
			}
			delete(body, "switchdate")
			if v, ok := body["switchtime"]; ok {
				if schedule["mode"] == "once" {
					schedule["date"] = v
				} else {
					schedule["time"] = v
				}
			}
			delete(body, "switchtime")
			body["schedule"] = schedule
		}
		if value, ok := body["value"]; ok {
			record, _ := body["record"].(map[string]any)
			if record == nil {
				record = map[string]any{}
				if old, ok := current["record"].(map[string]any); ok {
					for k, v := range old {
						record[k] = v
					}
				}
			}
			record["value"] = value
			delete(record, "values")
			body["record"] = record
			delete(body, "value")
		}
		if line, ok := body["line"]; ok {
			switch fmt.Sprint(line) {
			case "":
				body["proxy_mode"] = "keep"
			case "0":
				body["proxy_mode"] = "off"
			case "1":
				body["proxy_mode"] = "on"
			default:
				return fmt.Errorf("schedule line must be empty, 0 or 1")
			}
			delete(body, "line")
		}
		delete(body, "name")
	case "optimizations":
		legacy := body["rr"] != nil || body["recordnum"] != nil || body["cdn_type"] != nil || body["type"] != nil
		if rr, ok := body["rr"].(string); ok {
			body["record_names"] = strings.FieldsFunc(rr, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' })
			delete(body, "rr")
			if *name == "" {
				*name = rr
			}
		}
		renameParameter(body, "recordnum", "record_count")
		if v, ok := body["type"]; ok {
			n, e := intArgument(v)
			if e != nil || n < 0 || n > 1 {
				return fmt.Errorf("invalid optimization type")
			}
			body["line_mode"] = []string{"", "telecom_default"}[n]
			delete(body, "type")
		}
		if v, ok := body["ip_type"].(string); ok && (strings.Contains(v, "v4") || strings.Contains(v, "v6")) {
			families := []string{}
			for _, f := range strings.Split(v, ",") {
				switch f {
				case "v4":
					families = append(families, "ipv4")
				case "v6":
					families = append(families, "ipv6")
				default:
					return fmt.Errorf("invalid ip_type")
				}
			}
			body["ip_types"] = families
			delete(body, "ip_type")
		}
		if legacy {
			if creating {
				var defaults automation.OptimizationData
				if a.Store.Setting(r.Context(), "optimization", &defaults) == nil {
					if defaults.SourceProvider != "" {
						setDefault(body, "source_provider", defaults.SourceProvider)
					}
					if defaults.SourceConfig != nil {
						setDefault(body, "source_config", defaults.SourceConfig)
					}
					if defaults.SourceURL != "" {
						setDefault(body, "source_url", defaults.SourceURL)
					}
				}
				for k, v := range map[string]any{"record_count": 2, "ttl": 600, "interval_seconds": 3600, "ip_types": []string{"ipv4"}} {
					setDefault(body, k, v)
				}
			}
			if cdn := body["cdn_type"]; cdn != nil || creating {
				config := map[string]any{}
				switch old := get("source_config").(type) {
				case map[string]any:
					for k, v := range old {
						config[k] = v
					}
				case map[string]string:
					for k, v := range old {
						config[k] = v
					}
				}
				if cdn != nil {
					config["cdn_type"] = fmt.Sprint(cdn)
				}
				setDefault(config, "cdn_type", "1")
				body["source_config"] = config
			}
			delete(body, "cdn_type")
		}
	case "delegations":
		if did, ok := body["did"]; ok {
			body["account_domain_id"] = did
			delete(body, "did")
		}
		if rr, ok := body["rr"].(string); ok {
			targetID, _ := get("account_domain_id").(string)
			d, e := a.Store.Domain(r.Context(), targetID)
			if e != nil {
				return fmt.Errorf("invalid delegation domain")
			}
			rr = strings.TrimSuffix(rr, ".")
			if rr == "@" {
				rr = d.ASCIIName
			} else if !strings.HasSuffix(rr, "."+d.ASCIIName) {
				rr += "." + d.ASCIIName
			}
			body["target"] = rr
			delete(body, "rr")
		}
	}
	if *name == "" {
		*name, _ = body["remark"].(string)
	}
	return nil
}

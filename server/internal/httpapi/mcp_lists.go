package httpapi

import (
	"fmt"
	"strings"
)

func mcpListArguments(tool string, q map[string]any) error {
	if tool == "operation_log_query" {
		renameParameter(q, "uid", "actor_id")
		renameParameter(q, "domain", "domain_name")
		renameParameter(q, "limit", "page_size")
	}
	if tool == "domain_query" {
		renameParameter(q, "type", "provider")
		if v, ok := q["status"]; ok {
			switch fmt.Sprint(v) {
			case "1":
				q["expiry_status"] = "expiring"
			case "2":
				q["expiry_status"] = "expired"
			default:
				return fmt.Errorf("invalid domain expiry status")
			}
			delete(q, "status")
		}
	}
	if tool == "cert_order_query" || tool == "cert_deploy_query" {
		renameParameter(q, "aid", "account_id")
		renameParameter(q, "oid", "certificate_id")
		renameParameter(q, "domain", "certificate_domain")
		renameParameter(q, "type", "provider")
		if v, ok := q["status"]; ok {
			status := fmt.Sprint(v)
			if tool == "cert_order_query" {
				switch status {
				case "0":
					q["statuses"] = "pending,"
				case "1":
					q["statuses"] = "registered,ordered,pending_validation,order_created"
				case "2":
					q["statuses"] = "pending_dns,dns_set,validating,validation_ready,processing,finalized"
				case "3":
					q["status"] = "issued"
				case "4":
					q["status"] = "revoked"
				case "5":
					q["job_state"] = "failed"
				case "6":
					q["expires_within"] = 7
				case "7":
					q["expiry_status"] = "expired"
				default:
					if _, err := intArgument(v); err == nil {
						return fmt.Errorf("invalid certificate status")
					}
				}
			} else {
				switch status {
				case "0":
					q["job_state"] = "pending"
				case "1":
					q["job_state"] = "succeeded"
				case "-1":
					q["job_state"] = "failed"
				}
			}
			if status == "0" || status == "1" || status == "2" || status == "5" || status == "6" || status == "7" || tool == "cert_deploy_query" && (status == "-1") {
				delete(q, "status")
			}
		}
	}
	if tool == "dmonitor_query" || tool == "schedule_query" || tool == "optimizeip_query" {
		if v, ok := q["type"]; ok {
			fields := []string{"all", "host", "record_id", "main_value", "backup_value", "remark"}
			if tool == "schedule_query" {
				fields = []string{"all", "host", "record_id", "record_value", "remark"}
			}
			if tool == "optimizeip_query" {
				fields = []string{"all", "host", "remark"}
			}
			n, err := intArgument(v)
			if err != nil || n < 0 || n >= len(fields) {
				return fmt.Errorf("invalid search type")
			}
			q["search_field"] = fields[n]
			delete(q, "type")
		}
		if tool == "dmonitor_query" {
			if v, ok := q["status"]; ok {
				switch fmt.Sprint(v) {
				case "0":
					q["healthy"] = true
				case "1":
					q["healthy"] = false
				default:
					return fmt.Errorf("invalid health status")
				}
				delete(q, "status")
			}
		}
		if tool == "optimizeip_query" {
			if v, ok := q["status"]; ok {
				switch fmt.Sprint(v) {
				case "0":
					q["job_state"] = "pending"
				case "1":
					q["job_state"] = "succeeded"
				case "2":
					q["job_state"] = "failed"
				default:
					return fmt.Errorf("invalid optimization status")
				}
				delete(q, "status")
			}
		}
		if tool == "schedule_query" {
			if v, ok := q["stype"]; ok {
				switch fmt.Sprint(v) {
				case "0":
					q["schedule_type"] = "once"
				case "1":
					q["schedule_type"] = "periodic"
				default:
					return fmt.Errorf("invalid stype")
				}
				delete(q, "stype")
			}
		}
	}
	if tool == "list_provider_types" {
		if category, ok := q["category"].(string); ok && category != "" && !strings.Contains("|dns|cert|deploy|", "|"+category+"|") {
			return fmt.Errorf("invalid provider category")
		}
	}
	return nil
}

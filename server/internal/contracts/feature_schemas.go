package contracts

import (
	"github.com/dns-manager/dnsmgr/server/internal/automation"
	"github.com/dns-manager/dnsmgr/server/internal/cluster"
	"github.com/dns-manager/dnsmgr/server/internal/httpapi"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func (r *registry) fields(name string) map[string]Schema {
	return r.Schemas[name]["properties"].(map[string]Schema)
}

func planKinds() Schema    { return enumeration("same", "add", "conflict", "target_only", "unsupported") }
func clusterModes() Schema { return enumeration("preview", "watch", "enabled", "paused", "retired") }
func bounded(minimum, maximum int) Schema {
	return Schema{"type": "integer", "minimum": minimum, "maximum": maximum}
}
func optionalTime() Schema { return Schema{"anyOf": []Schema{ref("DateTime"), enumeration("")}} }

func featureSchemas(r *registry) {
	r.Schemas["JobID"] = object(map[string]Schema{"job_id": scalar("string")}, "job_id")
	r.register("BatchRiskChallenge", httpapi.BatchRiskChallenge{})
	risk := r.fields("BatchRiskChallenge")
	risk["code"] = enumeration("batch_risk_confirmation_required")
	r.Schemas["BatchRisk"] = risk["batch_risk"]
	risk["batch_risk"] = ref("BatchRisk")
	r.fields("BatchRisk")["confirmation"]["description"] = "仅用于同一操作者在到期前重新提交已复核的原始变更。"

	r.input("DNSPlanRequest", automation.DNSPlanRequest{})
	// Both modes decode the same Go input. The API requires a different source
	// identifier for historical restores and never accepts a client-built diff.
	req := r.fields("DNSPlanRequest")
	r.Schemas["DNSPlanRequest"] = Schema{"oneOf": []Schema{
		object(map[string]Schema{"mode": enumeration("compare"), "source_domain_id": req["source_domain_id"], "target_domain_id": req["target_domain_id"]}, "source_domain_id", "target_domain_id"),
		object(map[string]Schema{"mode": enumeration("restore"), "source_snapshot_id": req["source_snapshot_id"], "target_domain_id": req["target_domain_id"]}, "mode", "source_snapshot_id", "target_domain_id"),
	}}
	r.input("DNSPlanApply", automation.DNSPlanApply{})
	apply := r.fields("DNSPlanApply")
	apply["confirm"] = Schema{"type": "boolean", "const": true}
	apply["keys"] = Schema{"type": "array", "items": scalar("string"), "minItems": 1, "maxItems": 10000, "uniqueItems": true}
	apply["idempotency_key"] = Schema{"type": "string", "minLength": 1, "maxLength": 128}
	apply["risk_confirmation"]["writeOnly"] = true
	r.register("DNSPlanAccepted", automation.DNSPlanAccepted{})
	r.register("DNSPlan", automation.DNSPlan{})
	plan := r.fields("DNSPlan")
	plan["mode"] = enumeration("compare", "restore", "reverse", "cluster")
	plan["status"] = enumeration("collecting", "ready", "claimed", "expired", "failed")
	for _, field := range []string{"created_at", "expires_at", "source_time", "target_time"} {
		plan[field] = optionalTime()
	}
	r.register("DNSPlanGroup", automation.DNSPlanGroup{})
	group := r.fields("DNSPlanGroup")
	group["kind"] = planKinds()
	group["action"] = enumeration("skip", "create", "update", "delete")
	group["result"] = enumeration("", "pending", "unknown", "success", "failed", "partial")
	r.register("DNSPlanList", automation.DNSPlanList{})
	r.register("DNSPlanPage", automation.DNSPlanPage{})
	r.fields("DNSPlanList")["items"] = array(ref("DNSPlan"))
	r.fields("DNSPlanPage")["items"] = array(ref("DNSPlanGroup"))

	r.register("HistorySnapshot", httpapi.HistorySnapshot{})
	r.fields("HistorySnapshot")["status"] = enumeration("collecting", "complete", "incomplete")
	r.fields("HistorySnapshot")["completed_at"] = optionalTime()
	r.register("SnapshotPolicy", httpapi.SnapshotPolicy{})
	r.register("SnapshotAlert", automation.SnapshotAlert{})
	r.register("SnapshotTimeline", httpapi.SnapshotTimeline{})
	r.register("SnapshotDiff", automation.SnapshotDiff{})
	r.register("SnapshotDiffPage", httpapi.SnapshotDiffPage{})
	r.fields("SnapshotTimeline")["items"] = array(ref("HistorySnapshot"))
	r.fields("SnapshotTimeline")["alerts"] = array(ref("SnapshotAlert"))
	r.fields("SnapshotAlert")["status"] = enumeration("open", "recovered", "accepted")
	r.fields("SnapshotDiff")["change"] = enumeration("added", "modified", "removed")
	r.fields("SnapshotDiff")["before"] = array(scalar("string"))
	r.fields("SnapshotDiff")["after"] = array(scalar("string"))
	r.fields("SnapshotDiffPage")["items"] = array(ref("SnapshotDiff"))
	for _, name := range []string{"SnapshotAlert", "SnapshotDiff"} {
		fields := r.fields(name)
		fields["source"] = enumeration("known", "unknown")
		fields["public_status"] = enumeration("unchecked", "matched", "pending", "expected", "mismatch", "error")
	}
	r.register("TopologyDomain", httpapi.TopologyDomain{})
	r.register("TopologyEdge", httpapi.TopologyEdge{})
	r.fields("TopologyEdge")["hosts"] = array(scalar("string"))
	r.register("TopologyResponse", httpapi.TopologyResponse{})
	r.fields("TopologyResponse")["items"] = array(ref("TopologyEdge"))
	r.fields("TopologyResponse")["domains"] = array(ref("TopologyDomain"))
	for _, name := range []string{"SnapshotTimeline", "SnapshotDiffPage", "TopologyResponse", "DNSPlanList", "DNSPlanPage"} {
		r.fields(name)["pagination"] = ref("Pagination")
	}

	identitySchemas(r)
	certificateSchemas(r)
	resourceSchemas(r)
}

func identitySchemas(r *registry) {
	r.fields("Domain")["permissions"] = described(array(enumeration("dns:read", "dns:write", "dns:restricted")), "dns:restricted 表示另有主机名、记录类型和动作限制，整域权限与独立登录不可用。")
	r.input("RecordGrantRule", store.RecordGrantRule{})
	rule := r.fields("RecordGrantRule")
	rule["actions"] = array(enumeration("read", "create", "update", "delete", "status"))
	rule["types"] = array(scalar("string"))
	r.register("RecordGrantState", store.RecordGrantState{})
	r.fields("RecordGrantState")["rules"] = array(ref("RecordGrantRule"))
	r.fields("RecordGrantState")["permissions"] = array(scalar("string"))
	r.register("DDNSToken", store.DDNSToken{})
	r.fields("DDNSToken")["type"] = enumeration("A", "AAAA")
	r.register("DDNSIssued", httpapi.DDNSIssued{})
	r.register("DDNSList", httpapi.DDNSList{})
	r.fields("DDNSList")["items"] = array(ref("DDNSToken"))
	r.fields("DDNSIssued")["token"]["description"] = "仅签发或轮换成功时提供一次，不可从列表取回。"
	r.register("GroupMapping", store.GroupMapping{})
	r.input("IdentitySourceInput", store.IdentitySourceInput{})
	r.fields("IdentitySourceInput")["secret"]["writeOnly"] = true
	r.fields("IdentitySourceInput")["directory"] = enumeration("", "openldap", "ad")
	r.fields("IdentitySourceInput")["mappings"] = Schema{"type": "array", "items": ref("GroupMapping"), "maxItems": 256}
	r.input("IdentityBindingInput", store.IdentityBindingInput{})
	r.register("IdentityBinding", store.IdentityBinding{})
	r.register("IdentitySourceView", store.IdentitySourceView{})
	r.fields("IdentitySourceView")["kind"] = enumeration("oidc", "ldap")
	r.register("IdentitySourceList", store.IdentitySourceList{})
	r.fields("IdentitySourceList")["items"] = array(ref("IdentitySourceView"))
	r.input("DirectoryLogin", store.DirectoryLogin{})
	r.fields("DirectoryLogin")["password"]["writeOnly"] = true
	r.register("FederationMethods", store.FederationMethods{})
	r.register("Passkey", store.Passkey{})
	passkeySchemas(r)
}

func certificateSchemas(r *registry) {
	r.input("CertificateCheckPolicy", automation.CertificateCheckPolicy{})
	policy := r.fields("CertificateCheckPolicy")
	policy["mode"] = enumeration("strict", "cdn")
	policy["port"] = bounded(1, 65535)
	policy["grace_minutes"] = bounded(0, 1440)
	policy["addresses"] = Schema{"type": "array", "items": scalar("string"), "maxItems": 16, "uniqueItems": true}
	r.register("TLSEndpoint", automation.TLSEndpoint{})
	r.fields("TLSEndpoint")["status"] = enumeration("passed", "mismatch", "dns_error", "blocked", "too_many_addresses", "unreachable", "handshake_failed", "wrong_host", "invalid_time", "untrusted_chain", "timeout")
	r.register("CertificateCheckResult", automation.CertificateCheckResult{})
	r.register("DeploymentCheckView", automation.DeploymentCheckView{})
	for _, name := range []string{"CertificateCheckResult", "DeploymentCheckView"} {
		r.fields(name)["status"] = enumeration("disabled", "waiting", "queued", "propagating", "passed", "mismatch", "invalid", "unreachable", "stale", "failed", "cancelled")
	}
	r.fields("DeploymentCheckView")["mode"] = policy["mode"]
	r.fields("DeploymentCheckView")["receipt_status"] = enumeration("confirmed", "legacy", "missing", "outdated", "pending")
	r.register("RecheckDeploymentResponse", httpapi.RecheckDeploymentResponse{})

	r.register("WorkflowNode", automation.WorkflowNode{})
	r.fields("WorkflowNode")["id"] = bounded(1, 9999)
	r.fields("WorkflowNode")["days"] = bounded(1, 365)
	r.fields("WorkflowNode")["seconds"] = bounded(1, 604800)
	r.fields("WorkflowNode")["kind"] = enumeration("issue", "renew", "condition", "deploy", "wait", "verify", "notify")
	r.input("WorkflowDefinition", automation.WorkflowDefinition{})
	r.fields("WorkflowDefinition")["nodes"] = Schema{"type": "array", "items": ref("WorkflowNode"), "minItems": 1, "maxItems": 64}
	r.input("WorkflowPublishRequest", automation.WorkflowPublishRequest{})
	r.input("WorkflowRevisionRequest", automation.WorkflowRevisionRequest{})
	r.input("WorkflowRunRequest", automation.WorkflowRunRequest{})
	r.fields("WorkflowRunRequest")["request_id"]["pattern"] = "^[a-zA-Z0-9_-]{8,64}$"
	r.register("WorkflowStep", automation.WorkflowStep{})
	r.fields("WorkflowStep")["kind"] = r.fields("WorkflowNode")["kind"]
	r.register("WorkflowVersion", automation.WorkflowVersion{})
	r.register("WorkflowRun", automation.WorkflowRun{})
	r.register("WorkflowResource", automation.WorkflowResource{})
	r.register("WorkflowPreview", automation.WorkflowPreview{})
	r.register("WorkflowCatalog", automation.WorkflowCatalog{})
	r.fields("WorkflowVersion")["state"] = enumeration("draft", "published", "disabled")
	r.fields("WorkflowRun")["state"] = enumeration("running", "held", "paused", "blocked", "failed", "succeeded", "cancelled")
	r.fields("WorkflowRun")["steps"] = array(ref("WorkflowStep"))
	r.fields("WorkflowPreview")["steps"] = array(ref("WorkflowStep"))
	r.fields("WorkflowPreview")["changes"] = array(scalar("string"))
	r.fields("WorkflowCatalog")["resources"] = array(ref("WorkflowResource"))
	r.fields("WorkflowCatalog")["versions"] = array(ref("WorkflowVersion"))
	r.fields("WorkflowCatalog")["runs"] = array(ref("WorkflowRun"))
}

func resourceSchemas(r *registry) {
	r.input("AssetProfile", store.AssetProfile{})
	r.register("AssetSource", store.AssetSource{})
	r.register("AssetItem", store.AssetItem{})
	r.fields("AssetItem")["sources"] = array(ref("AssetSource"))
	r.fields("AssetItem")["observed"] = array(ref("AssetSource"))
	for _, name := range []string{"AssetProfile", "AssetItem"} {
		r.fields(name)["renewal"] = enumeration("manual", "automatic", "none")
	}
	r.input("BillInput", store.BillInput{})
	r.register("BillItem", store.BillItem{})
	r.register("BillTotal", store.BillTotal{})
	r.register("BillReport", store.BillReport{})
	r.register("BillImport", store.BillImport{})
	for _, name := range []string{"BillInput", "BillItem"} {
		for _, key := range []string{"period_start", "period_end", "due_date"} {
			r.fields(name)[key] = Schema{"type": "string", "format": "date"}
		}
	}
	for _, name := range []string{"BillReport", "BillImport"} {
		r.fields(name)["items"] = array(ref("BillItem"))
		r.fields(name)["totals"] = array(ref("BillTotal"))
	}
	r.input("ClusterCredentials", cluster.Credentials{})
	r.fields("ClusterCredentials")["token"]["writeOnly"] = true
	r.Schemas["ClusterCredentials"]["required"] = []string{"token"}
	r.register("ClusterPolicy", cluster.Policy{})
	r.fields("ClusterPolicy")["mode"] = clusterModes()
	r.register("ClusterDiff", cluster.Diff{})
	r.fields("ClusterDiff")["kind"] = enumeration("create", "update", "same", "conflict", "waiting", "review")
	r.fields("ClusterDiff")["current"] = array(scalar("string"))
	r.fields("ClusterDiff")["desired"] = array(scalar("string"))
}

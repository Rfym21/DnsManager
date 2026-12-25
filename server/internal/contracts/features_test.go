package contracts

import (
	"go/ast"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestFeatureOperations(t *testing.T) {
	doc, err := Document(repositoryRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	byHandler := map[string]map[string]any{}
	for _, item := range doc["paths"].(map[string]any) {
		for method, raw := range item.(map[string]any) {
			op := raw.(map[string]any)
			name := op["x-go-handler"].(string)
			byHandler[name] = op
			if _, err := featureSpecification(Route{Handler: name}); err != nil {
				continue
			}
			mutates := method != "get"
			if (method == "post" || method == "put") != (op["requestBody"] != nil) {
				t.Errorf("%s %s: unexpected request body contract", method, name)
			}
			auth := op["x-authorization"].(string)
			csrf := false
			for _, p := range op["parameters"].([]map[string]any) {
				if p["name"] == "X-CSRF-Token" {
					csrf = true
					if p["required"] != sessionOnly(auth) {
						t.Errorf("%s: incorrect CSRF requirement", name)
					}
				}
			}
			if csrf != (mutates && auth != "public") {
				t.Errorf("%s: CSRF parameter does not match security", name)
			}
		}
	}
	for _, tc := range []struct {
		auth, status, names string
	}{
		{"public", "200", "passkeyStatus beginPasskeyLogin finishPasskeyLogin federatedMethods ldapLogin startOIDC"},
		{"public", "303", "finishOIDC"},
		{"device", "200", "ddnsUpdate"},
		{"personal", "200", "listDDNSTokens rotateDDNSToken revokeDDNSToken listPasskeys beginPasskeyRegistration revokePasskey"},
		{"personal", "201", "createDDNSToken finishPasskeyRegistration"},
		{"local-admin-session", "200", "identitySources saveIdentitySource unbindIdentity"},
		{"local-admin-session", "201", "bindIdentity"},
		{"admin", "200", "deploymentChecks configureDeploymentChecks"},
		{"admin", "202", "recheckDeployment"},
		{"whole-domain-read", "200", "listDomainSnapshots diffDomainSnapshots getTopology"},
		{"admin-session", "200", "setSnapshotPolicy acceptSnapshotBaseline ignoreSnapshotAlert readRecordGrants replaceRecordGrants"},
		{"admin-session", "200", "listCertificateWorkflows previewCertificateWorkflow publishCertificateWorkflow disableCertificateWorkflow pauseCertificateWorkflow resumeCertificateWorkflow cancelCertificateWorkflow"},
		{"admin-session", "200", "listAssets saveAsset setAssetReminders listAssetBills importAssetBills exportAssetBills"},
		{"admin-session", "200", "listClusterPolicies getClusterPolicy setClusterMode rotateClusterCredentials"},
		{"admin-session", "201", "createClusterPolicy createCertificateWorkflow"},
		{"admin-session", "202", "captureDomainSnapshot runCertificateWorkflow scanClusterPolicy planClusterPolicy"},
	} {
		for _, name := range strings.Fields(tc.names) {
			op, ok := byHandler[name]
			if !ok {
				t.Errorf("route missing: %s", name)
				continue
			}
			if op["x-authorization"] != tc.auth || op["responses"].(map[string]any)[tc.status] == nil {
				t.Errorf("%s must use %s and status %s", name, tc.auth, tc.status)
			}
			var want []map[string][]string
			switch tc.auth {
			case "public":
				want = []map[string][]string{}
			case "device":
				want = []map[string][]string{{"deviceToken": {}}}
			case "local-admin-session", "admin-session", "personal":
				want = []map[string][]string{{"sessionCookie": {}}}
			default:
				want = []map[string][]string{{"sessionCookie": {}}, {"bearerToken": {}}}
			}
			if !reflect.DeepEqual(op["security"], want) {
				t.Errorf("%s security = %v", name, op["security"])
			}
		}
	}
	redirect := byHandler["finishOIDC"]["responses"].(map[string]any)
	if len(redirect) != 1 || redirect["303"].(map[string]any)["headers"] == nil || redirect["303"].(map[string]any)["content"] != nil {
		t.Fatal("OIDC callback must be a redirect, not a JSON endpoint")
	}
	ddns := byHandler["ddnsUpdate"]
	for _, code := range []string{"200", "400", "403", "409", "429", "502", "503"} {
		response := ddns["responses"].(map[string]any)[code].(map[string]any)
		content := response["content"].(map[string]any)
		if len(content) != 1 || content["text/plain"] == nil {
			t.Errorf("ddns %s must be text/plain", code)
		}
	}
	for name, want := range map[string][]string{"ddnsUpdate": {"domains", "token"}, "diffDomainSnapshots": {"from", "to"}, "getTopology": {}} {
		var required []string
		for _, param := range byHandler[name]["parameters"].([]map[string]any) {
			if param["in"] == "query" && param["required"] == true {
				required = append(required, param["name"].(string))
			}
		}
		if !slices.Equal(required, want) {
			t.Errorf("%s required queries: %v", name, required)
		}
	}
	for _, name := range []string{"recordBatch", "setRecordGroup"} {
		resp := byHandler[name]["responses"].(map[string]any)["422"].(map[string]any)
		if !slices.Contains(resp["x-error-codes"].([]string), "batch_risk_confirmation_required") {
			t.Fatalf("missing review error code in %s", name)
		}
		body := resp["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(Schema)
		if !reflect.DeepEqual(body["oneOf"], []Schema{ref("Error"), ref("BatchRiskChallenge")}) {
			t.Fatalf("missing risk response in %s", name)
		}
	}
	types, err := TypeScript(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"get_api_v1_topology", "post_api_v1_passkeys_id_revoke", "post_api_v1_certificate_workflows_id_publish", "get_ddns_update"} {
		if !strings.Contains(string(types), expected) {
			t.Errorf("missing typed operation %s", expected)
		}
	}
}

func TestFeatureRequestsAndSensitiveFields(t *testing.T) {
	doc, err := Document(repositoryRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	schemas := doc["components"].(map[string]any)["schemas"].(map[string]Schema)
	for name, keys := range map[string][]string{
		"Passkey":            {"Credential", "credential", "public_key", "origin", "revision"},
		"DDNSToken":          {"provider_domain_id", "token", "token_hash"},
		"ClusterPolicy":      {"credentials", "Credentials", "token", "owner_id", "AccountID", "RemoteID", "SnapshotID"},
		"IdentitySourceView": {"secret"}, "IdentityBinding": {"subject"},
		"WorkflowRun":         {"ownerID", "fingerprint", "checkpoint_data"},
		"WorkflowVersion":     {"ownerID", "bindings"},
		"DeploymentCheckView": {"submission", "private_key", "fullchain"},
		"DNSPlan":             {"owner_id", "Source", "Target", "ConfigHash", "submission"},
	} {
		props := schemas[name]["properties"].(map[string]Schema)
		for _, key := range keys {
			if _, ok := props[key]; ok {
				t.Errorf("private field leaked: %s.%s", name, key)
			}
		}
	}
	for name, key := range map[string]string{
		"IdentitySourceInput": "secret", "DirectoryLogin": "password", "post_api_v1_passkeys_register_beginRequest": "current_password",
		"post_api_v1_auth_login_passkey_finishRequest": "credential", "post_api_v1_cluster_sync_policiesRequest": "token",
		"post_api_v1_cluster_sync_policies_id_credentialsRequest": "token", "DNSPlanApply": "risk_confirmation",
	} {
		props := schemas[name]["properties"].(map[string]Schema)
		if props[key]["writeOnly"] != true || props[""] != nil {
			t.Errorf("expected flat write-only field %s.%s", name, key)
		}
	}
	for name, want := range map[string]string{
		"post_api_v1_certificate_workflows_id_publishRequest":    "WorkflowPublishRequest",
		"post_api_v1_certificate_workflow_runs_id_resumeRequest": "WorkflowRevisionRequest",
		"put_api_v1_deployments_id_checksRequest":                "CertificateCheckPolicy",
		"put_api_v1_identity_sources_kindRequest":                "IdentitySourceInput",
	} {
		if !reflect.DeepEqual(schemas[name], ref(want)) {
			t.Errorf("%s must reference %s", name, want)
		}
	}
	for name, schema := range schemas {
		props, ok := schema["properties"].(map[string]Schema)
		if !ok {
			continue
		}
		if props[""] != nil {
			t.Errorf("%s contains an unnamed embedded field", name)
		}
		required, _ := schema["required"].([]string)
		for _, key := range required {
			if props[key] == nil {
				t.Errorf("%s requires nonexistent property %s", name, key)
			}
		}
	}
	r := newRegistry()
	catalog(r)
	readOnly := &ast.SelectorExpr{X: ast.NewIdent("store"), Sel: ast.NewIdent("IdentitySourceView")}
	if _, err := expressionSchema(readOnly, r, nil, nil); err == nil {
		t.Fatal("read-only DTO became writable")
	}
}

package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A reviewed batch applies only to the exact operations listed. Adding a platform
// or action never inherits evidence based on its name or its platform category.
type batch struct {
	Level, Date, Version string
	Claims               []claim
}
type claim struct{ kind, ids, operations, source string }

const (
	dnsTests    = "server/internal/providers/dns/"
	deployTests = "server/internal/providers/deploy/"
	mcpTests    = "server/internal/httpapi/"
	records     = "list_records get_record create_record update_record delete_record"
)

var observations = []batch{{"mock", "2026-12-25", "2.3.3", []claim{
	{"dns", "cloudflare", "list_records create_record update_record delete_record status remark", dnsTests + "provider_test.go#TestCloudflareCRUDAndPauseRoot"},
	{"dns", "cloudflare", "list_domains", dnsTests + "provider_test.go#TestCloudflareDomainPaginationLimit"},
	{"dns", "aliyun dnspod", "list_domains", dnsTests + "provider_test.go#TestAliyunSignatureAndDNSPodPagination"},
	{"dns", "aliyun dnspod", records + " status remark logs groups", dnsTests + "cloud_protocol_test.go#TestAliDNSPodCRUDAndCapabilities"},
	{"dns", "aliyun", "weight_groups", dnsTests + "cloud_protocol_test.go#TestAliDNSPodCRUDAndCapabilities"},
	{"dns", "dnspod", "aliases", dnsTests + "cloud_protocol_test.go#TestAliDNSPodCRUDAndCapabilities"},
	{"dns", "huawei baidu", "list_domains " + records, dnsTests + "cloud_protocol_test.go#TestCloudRESTProtocols"},
	{"dns", "huoshan jdcloud", "list_domains " + records + " status", dnsTests + "cloud_protocol_test.go#TestVolcJDProtocols"},
	{"dns", "aliyunesa tencenteo", "list_domains " + records, dnsTests + "cloud_protocol_test.go#TestEdgeRPCProtocols"},
	{"dns", "tencenteo", "status", dnsTests + "cloud_protocol_test.go#TestEdgeRPCProtocols"},
	{"dns", "dynadot", "validate list_domains " + records + " redirect", dnsTests + "dynadot_test.go#TestDynadotDomainAndRecordRoundTrip"},
	{"dns", "dynv6 dnsla spaceship", "list_domains " + records, dnsTests + "other_protocol_test.go#TestRESTProviderProtocols"},
	{"dns", "dnsla", "status", dnsTests + "other_protocol_test.go#TestRESTProviderProtocols"},
	{"dns", "namesilo west dnsmgr", "list_domains " + records, dnsTests + "other_protocol_test.go#TestFormProviderProtocols"},
	{"dns", "west dnsmgr", "status", dnsTests + "other_protocol_test.go#TestFormProviderProtocols"},
	{"dns", "henet", "list_domains " + records, dnsTests + "other_protocol_test.go#TestHENativeSessionHTMLProtocol"},
	{"dns", "bt goedge technitium", "list_domains " + records + " status remark", dnsTests + "other_protocol_test.go#TestBTGoEdgeTechnitiumProtocols"},
	{"dns", "qingcloud", "list_domains " + records + " status", dnsTests + "other_protocol_test.go#TestQingcloudGroupProtocol"},
	{"dns", "powerdns", "get_record create_record update_record delete_record status remark", dnsTests + "provider_test.go#TestPowerDNSCRUDAndStatuses"},
	{"dns", "aws", "list_domains update_record", dnsTests + "provider_test.go#TestRoute53MarkerAndSiblingWrite"},
	{"dns", "aws", "get_record create_record delete_record", dnsTests + "provider_test.go#TestRoute53CRUDProtocol"},
	{"deploy", "btpanel mwpanel ratpanel acepanel btwin btwaf xp lucky safeline opanel proxmox directadmin uusec gcore cachefly samwaf axisnow rainyun baishan kuocai cdnfly lecdn goedge doge cloudpanel amh kangle kangleadmin upyun synology nginxproxymanager qzyun huawei baidu ctyun huoshan ksyun west wangsu qiniu ucloud s3storage aws aliyun tencent k8s unicloud", "deploy", deployTests + "protocol_test.go#TestDeploymentHTTPProtocolMatrix"},
	{"deploy", "ssh", "deploy", deployTests + "protocol_files_test.go#TestSSHDeploymentWireWritesPermissionsAndReloadOutcome"},
	{"deploy", "ftp", "deploy", deployTests + "protocol_files_test.go#TestFTPDeploymentWireTemporaryUploadRenameAndLostReceipt"},
	{"deploy", "fnos", "deploy", deployTests + "protocol_files_test.go#TestFnOSDeploymentWireInventoryStdinAndServiceSequence"},
	{"deploy", "local", "deploy", deployTests + "provider_test.go#TestLocalDeploymentConfinementAndPFX"},
	{"mcp", "domain_manage", "batch_remark", mcpTests + "mcp_test.go#TestMCPToolAccessAndDispatch"},
	{"mcp", "record_query", "list", mcpTests + "mcp_test.go#TestMCPToolAccessAndDispatch"},
	{"mcp", "record_manage", "add", mcpTests + "mcp_test.go#TestMCPToolAccessAndDispatch"},
	{"mcp", "list_provider_types", "query", mcpTests + "mcp_test.go#TestMCPOrderDefaultsAndActions"},
	{"mcp", "cert_order_manage", "add set_auto batch reset", mcpTests + "mcp_test.go#TestMCPOrderDefaultsAndActions"},
	{"mcp", "record_manage", "weight_update", mcpTests + "mcp_protocol_test.go#TestMCPWeightsValidationAndPartialFailure"},
	{"mcp", "record_query", "weight_list", mcpTests + "mcp_protocol_test.go#TestMCPWeightsValidationAndPartialFailure"},
	{"mcp", "cf_tunnel_manage", "public_hostname_save public_hostname_delete", mcpTests + "mcp_protocol_test.go#TestMCPCloudflareIngressPathAndDNSOwnership"},
	{"mcp", "cf_hostname_manage", "batch_add batch_update", mcpTests + "mcp_protocol_test.go#TestMCPCloudflareHostnameBatchArguments"},
	{"mcp", "dmonitor_manage schedule_manage optimizeip_manage", "add edit", mcpTests + "mcp_parity_test.go#TestMCPLegacyTasksAndPartialEdits"},
	{"mcp", "dmonitor_query", "overview info logs", mcpTests + "mcp_parity_test.go#TestMCPMonitorStatisticsHistoryAndCleanup"},
	{"mcp", "dmonitor_manage", "clean_logs", mcpTests + "mcp_parity_test.go#TestMCPMonitorStatisticsHistoryAndCleanup"},
	{"mcp", "cert_order_query", "get show_log", mcpTests + "mcp_parity_test.go#TestMCPCertificateExportsReplacementAndProcessLogs"},
	{"mcp", "cert_order_manage", "edit", mcpTests + "mcp_parity_test.go#TestMCPCertificateExportsReplacementAndProcessLogs"},
	{"mcp", "optimizeip_query", "api_balance", mcpTests + "mcp_parity_test.go#TestMCPGlobalQuotaAndDomainCreation"},
	{"mcp", "domain_manage", "add batch_set_notice", mcpTests + "mcp_parity_test.go#TestMCPGlobalQuotaAndDomainCreation"},
	{"mcp", "dns_account_manage domain_manage", "edit", mcpTests + "mcp_parity_test.go#TestMCPAccountEditsAndLegacyListFilters"},
	{"mcp", "cert_account_manage cert_deploy_manage", "add edit", mcpTests + "mcp_parity_test.go#TestMCPAccountEditsAndLegacyListFilters"},
	{"mcp", "domain_query", "info", mcpTests + "mcp_parity_test.go#TestMCPAccountEditsAndLegacyListFilters"},
	{"mcp", "cert_order_query cert_deploy_query optimizeip_query", "list", mcpTests + "mcp_parity_test.go#TestMCPAccountEditsAndLegacyListFilters"},
}}, {"mock", "2026-12-25", "2.3.3-dev", []claim{
	{"dns", "cloudflare dnspod aliyun", "snapshot_page", "server/internal/zoneplan/collect_test.go#TestZonePlanAdapterPages"},
}}}

func validateSource(root, level, source string) error {
	file, name, _ := strings.Cut(source, "#")
	if !filepath.IsLocal(file) || filepath.ToSlash(filepath.Clean(file)) != file {
		return fmt.Errorf("invalid evidence path: %s", file)
	}
	full := filepath.Join(root, file)
	if level != "mock" {
		if !strings.HasPrefix(file, "docs/") || !strings.HasSuffix(file, ".md") {
			return fmt.Errorf("live evidence needs a public report in docs/: %s", source)
		}
		info, err := os.Stat(full)
		if err != nil {
			return fmt.Errorf("live evidence: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("empty live report %s", source)
		}
		return nil
	}
	if !strings.HasSuffix(file, "_test.go") || !strings.HasPrefix(name, "Test") {
		return fmt.Errorf("mock evidence needs a test reference: %s", source)
	}
	tree, err := parser.ParseFile(token.NewFileSet(), full, nil, parser.SkipObjectResolution)
	if err != nil {
		return fmt.Errorf("mock evidence: %w", err)
	}
	for _, decl := range tree.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Recv == nil && f.Name.Name == name {
			return nil
		}
	}
	return fmt.Errorf("test not found: %s", source)
}

func attach(root string, entries []platform, b batch) error {
	if b.Level != "mock" && b.Level != "read" && b.Level != "write" {
		return fmt.Errorf("unrecognized evidence level %q", b.Level)
	}
	if _, err := time.Parse(time.DateOnly, b.Date); err != nil {
		return fmt.Errorf("invalid evidence date: %w", err)
	}
	if strings.TrimSpace(b.Version) == "" {
		return fmt.Errorf("missing evidence version")
	}
	index := map[string]*operation{}
	for _, p := range entries {
		for i := range p.Operations {
			op := &p.Operations[i]
			index[p.Kind+"/"+p.ID+"/"+op.ID] = op
		}
	}
	for _, row := range b.Claims {
		if err := validateSource(root, b.Level, row.source); err != nil {
			return err
		}
		if len(strings.Fields(row.ids)) == 0 || len(strings.Fields(row.operations)) == 0 {
			return fmt.Errorf("empty evidence claim: %s", row.source)
		}
		for _, id := range strings.Fields(row.ids) {
			for _, action := range strings.Fields(row.operations) {
				key := row.kind + "/" + id + "/" + action
				op := index[key]
				if op == nil {
					return fmt.Errorf("unknown operation %s in %s", key, row.source)
				}
				target := map[string]**evidence{"mock": &op.Mock, "read": &op.Read, "write": &op.Write}[b.Level]
				if *target != nil {
					return fmt.Errorf("duplicate %s evidence for %s", b.Level, key)
				}
				*target = &evidence{b.Date, b.Version, row.source}
			}
		}
	}
	return nil
}

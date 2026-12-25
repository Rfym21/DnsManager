package contracts

import "fmt"

func sessionOnly(kind string) bool {
	switch kind {
	case "personal", "admin-session", "local-admin-session":
		return true
	}
	return false
}

func securityRequirements(spec operationSpec) []map[string][]string {
	switch {
	case spec.Authority == "legacy":
		return []map[string][]string{{"legacyDigest": {}}}
	case spec.Authority == "device":
		return []map[string][]string{{"deviceToken": {}}}
	case spec.Public:
		return []map[string][]string{}
	case spec.Authority == "mcp":
		return []map[string][]string{{"bearerToken": {}}}
	case sessionOnly(spec.Authority):
		return []map[string][]string{{"sessionCookie": {}}}
	default:
		return []map[string][]string{{"sessionCookie": {}}, {"bearerToken": {}}}
	}
}

// featureSpecification documents each named handler registered by an optional
// module. Route paths and methods are still taken exclusively from chi.Walk.
func featureSpecification(route Route) (operationSpec, error) {
	s := operationSpec{Authority: "admin-session", Response: ref("OK")}
	str, integer, boolean := scalar("string"), scalar("integer"), scalar("boolean")
	switch route.Handler {
	case "createDNSPlan":
		s.Authority, s.Summary = "whole-domain-read", "采集两端记录并生成只读对照或历史恢复预览"
		s.Description = "compare 需同时具备源域和目标域读取权限。restore 还需目标域 dns:write，填写历史快照 ID。预览不写入平台。"
		s.Status, s.Response = "202", ref("DNSPlanAccepted")
	case "listDNSPlans":
		s.Authority, s.Summary = "whole-domain-read", "分页读取可见的 DNS 计划"
		s.Description = "逐个核对计划关联域名。访问他人的计划须为管理员，Bearer 另需 admin 范围。历史恢复和反向计划还需目标域写权限。集群计划限管理员 Cookie 会话。"
		s.Response = ref("DNSPlanList")
	case "getDNSPlan":
		s.Authority, s.Summary = "whole-domain-read", "读取 DNS 计划及脱敏的逐组差异"
		s.Description = "访问他人的计划须为管理员，Bearer 另需 admin 范围。历史恢复和反向计划还需目标域写权限。集群计划限管理员 Cookie 会话。kind 可筛选差异类型。"
		s.Response = ref("DNSPlanPage")
	case "applyDNSPlan":
		s.Authority, s.Summary = "whole-domain-write", "确认并提交 DNS 计划所选变更"
		s.Description = "访问他人的计划须为管理员，Bearer 另需 admin 范围。集群计划限管理员 Cookie 会话。版本、所选组键和确认结果必须匹配。更新、删除需额外确认。幂等键绑定请求内容，高风险批次须先复核影响范围。"
		s.Status, s.Response = "202", ref("DNSPlanAccepted")
	case "reverseDNSPlan":
		s.Authority, s.Summary = "whole-domain-write", "从已执行的变更生成反向预览"
		s.Description = "只生成新计划。实际回退需复核差异并重新确认。"
		s.Status, s.Response = "202", ref("DNSPlanAccepted")
	case "deploymentChecks":
		s.Authority, s.Summary, s.Response = "admin", "读取部署回执和逐端点 TLS 核验结果", ref("DeploymentCheckView")
	case "configureDeploymentChecks":
		s.Authority, s.Summary, s.Response = "admin", "配置部署后的 TLS 核验", ref("DeploymentCheckView")
		s.Description = "strict 校验叶证书指纹，cdn 只核验域名和有效链。提交当前策略版本，停用不会撤销部署。"
	case "recheckDeployment":
		s.Authority, s.Summary = "admin", "针对已有部署回执重新核验 TLS"
		s.Description = "仅发起核验，不重新部署，也不允许覆盖已登记目标。"
		s.Status, s.Response = "202", ref("RecheckDeploymentResponse")
	case "listDomainSnapshots":
		s.Authority, s.Summary, s.Response = "whole-domain-read", "读取快照时间线、策略和变更事件", ref("SnapshotTimeline")
	case "diffDomainSnapshots":
		s.Authority, s.Summary, s.Response = "whole-domain-read", "分页比较同一域名的两份完整快照", ref("SnapshotDiffPage")
		s.Description = "仅列出变化的记录组，敏感内容已脱敏。"
	case "captureDomainSnapshot":
		s.Summary, s.Status, s.Response = "提交完整域名快照采集任务", "202", ref("JobID")
	case "setSnapshotPolicy":
		s.Summary = "设置定时快照、变更通知和保留策略"
		s.Description = "mute_until 留空取消静默。公开解析核验为可选项。"
	case "acceptSnapshotBaseline":
		s.Summary = "将最新完整快照设为新基线"
	case "ignoreSnapshotAlert":
		s.Summary = "设置或取消一条未恢复变更的静默期"
	case "readRecordGrants", "replaceRecordGrants":
		s.Summary, s.Response = "查询用户的域名记录授权", ref("RecordGrantState")
		if route.Handler == "replaceRecordGrants" {
			s.Summary = "按修订号替换用户的域名记录授权"
			s.Description = "显式恢复整域授权时使用 restore_domain，规则按主机名、子树、记录类型和动作共同限制。"
		}
	case "listDDNSTokens":
		s.Authority, s.Summary, s.Response = "personal", "列出域名的单记录设备凭据", ref("DDNSList")
		s.Description = "普通用户只查看本人凭据，管理员可跨用户查看。列表不返回设备密钥。"
	case "createDDNSToken", "rotateDDNSToken":
		s.Authority, s.Summary, s.Response = "personal", "轮换本人的设备凭据并保留原到期日", ref("DDNSIssued")
		if route.Handler == "createDDNSToken" {
			s.Summary, s.Status = "签发单条 A 或 AAAA 记录的设备凭据", "201"
		}
		s.Description = "需同时拥有该记录的读取和更新权限。明文设备凭据只在本次响应显示。"
	case "revokeDDNSToken":
		s.Authority, s.Summary = "personal", "撤销本人或管理员可管理的设备凭据"
	case "ddnsUpdate":
		s.Public, s.Authority, s.Summary = true, "device", "通过 DuckDNS 兼容接口更新设备绑定地址"
		s.Description = "只接受绑定该记录的设备凭据。ip 和 ipv6 最多填写一项，省略地址时按请求来源推断。verbose=true 时成功响应为 OK、IPv4、IPv6、UPDATED 或 NOCHANGE 分行文本，未用的地址行为空。"
		s.ResponseType = "text/plain"
		s.Response = Schema{"type": "string", "pattern": "^OK(\\n[^\\n]*\\n[^\\n]*\\n(UPDATED|NOCHANGE))?$"}
	case "passkeyStatus":
		s.Public, s.Authority, s.Summary = true, "public", "查询通行密钥登录是否启用"
		s.Response = object(map[string]Schema{"enabled": boolean}, "enabled")
	case "beginPasskeyLogin", "finishPasskeyLogin":
		s.Public, s.Authority = true, "public"
		s.Summary, s.Response = "获取通行密钥登录挑战", ref("PasskeyAuthentication")
		s.Description = "需同源请求。按站点配置提供图形验证码。"
		if route.Handler == "finishPasskeyLogin" {
			s.Summary, s.Response = "验证通行密钥断言并登录", ref("Session")
			s.Description = "同源提交一次性挑战 ID 和浏览器凭据，已启用 TOTP 时另需动态码。"
		}
	case "listPasskeys":
		s.Authority, s.Summary = "personal", "查询本地账号的通行密钥"
		s.Response = object(map[string]Schema{"enabled": boolean, "items": array(ref("Passkey"))}, "enabled", "items")
	case "beginPasskeyRegistration":
		s.Authority, s.Summary, s.Response = "personal", "重新验证本地账号并获取注册挑战", ref("PasskeyRegistration")
	case "finishPasskeyRegistration":
		s.Authority, s.Summary = "personal", "完成通行密钥注册"
		s.Status, s.Response = "201", ref("Passkey")
	case "revokePasskey":
		s.Authority, s.Summary = "personal", "重新验证本地账号并撤销通行密钥"
	case "identitySources":
		s.Authority, s.Summary, s.Response = "local-admin-session", "查询身份源、组映射和绑定", ref("IdentitySourceList")
	case "saveIdentitySource":
		s.Authority, s.Summary = "local-admin-session", "配置 OIDC 或 LDAP 身份源"
	case "bindIdentity":
		s.Authority, s.Summary, s.Status = "local-admin-session", "绑定外部身份", "201"
		s.Response = object(map[string]Schema{"id": str}, "id")
	case "unbindIdentity":
		s.Authority, s.Summary = "local-admin-session", "解除外部身份绑定"
	case "federatedMethods":
		s.Public, s.Authority, s.Summary, s.Response = true, "public", "查询启用的外部登录方式", ref("FederationMethods")
	case "ldapLogin":
		s.Public, s.Authority, s.Summary, s.Response = true, "public", "同源提交 LDAP 目录登录", ref("Session")
	case "startOIDC":
		s.Public, s.Authority, s.Summary = true, "public", "同源请求 OIDC 授权地址"
		s.Response = object(map[string]Schema{"url": str}, "url")
	case "finishOIDC":
		s.Public, s.Authority, s.Summary, s.Status = true, "public", "处理 OIDC 授权回调", "303"
	case "getTopology":
		s.Authority, s.Summary, s.Response = "whole-domain-read", "查询解析关系及反向引用", ref("TopologyResponse")
		s.Description = "按当前权限筛选可见域名，管理员凭据还需 admin 范围才能看到 SSH、FTP 主机。"
	case "listCertificateWorkflows":
		s.Summary, s.Response = "列出证书流程版本、运行和可选资源", ref("WorkflowCatalog")
	case "createCertificateWorkflow":
		s.Summary, s.Status, s.Response = "保存证书流程草稿", "201", ref("WorkflowVersion")
	case "previewCertificateWorkflow":
		s.Summary, s.Response = "只读试跑证书流程", ref("WorkflowPreview")
	case "publishCertificateWorkflow":
		s.Summary, s.Response = "发布证书流程版本", ref("WorkflowVersion")
	case "disableCertificateWorkflow":
		s.Summary, s.Response = "停用证书流程版本", ref("WorkflowVersion")
	case "runCertificateWorkflow":
		s.Summary, s.Status, s.Response = "按请求标识运行指定流程版本", "202", ref("WorkflowRun")
	case "pauseCertificateWorkflow":
		s.Summary, s.Response = "暂停证书流程运行", ref("WorkflowRun")
		s.Description = "若当前节点正在写入，返回冲突，请核对任务进度后再试。"
	case "resumeCertificateWorkflow":
		s.Summary, s.Response = "继续指定的证书流程运行", ref("WorkflowRun")
	case "cancelCertificateWorkflow":
		s.Summary, s.Response = "取消指定的证书流程运行", ref("WorkflowRun")
	case "listAssets":
		s.Summary = "读取域名资产及托管来源"
		s.Response = object(map[string]Schema{"items": array(ref("AssetItem")), "reminders_enabled": boolean}, "items", "reminders_enabled")
	case "saveAsset":
		s.Summary = "按版本更新注册域名台账"
	case "setAssetReminders":
		s.Summary = "设置账单提醒开关"
	case "listAssetBills":
		s.Summary, s.Response = "按月份、注册商和币种查询账单", ref("BillReport")
	case "importAssetBills":
		s.Summary, s.Response = "预览或提交账单导入", ref("BillImport")
		s.Description = "commit=false 只预览，不写入账单。金额使用十进制字符串，按币种汇总。"
	case "exportAssetBills":
		s.Summary = "导出筛选后的账单报表"
		s.Response = object(map[string]Schema{"filename": str, "content_type": str, "content": str, "base64": boolean, "total": integer}, "filename", "content_type", "content", "base64", "total")
	case "listClusterPolicies":
		s.Summary, s.Response = "列出 Kubernetes 同步策略", list(ref("ClusterPolicy"))
	case "getClusterPolicy":
		s.Summary = "读取 Kubernetes 策略和候选差异"
		s.Response = object(map[string]Schema{"policy": ref("ClusterPolicy"), "items": array(ref("ClusterDiff"))}, "policy", "items")
	case "createClusterPolicy", "setClusterMode", "rotateClusterCredentials":
		s.Response = object(map[string]Schema{"policy": ref("ClusterPolicy")}, "policy")
		switch route.Handler {
		case "createClusterPolicy":
			s.Summary, s.Status = "创建 Kubernetes 只读预览策略", "201"
		case "setClusterMode":
			s.Summary = "切换或停用 Kubernetes 同步策略"
		case "rotateClusterCredentials":
			s.Summary = "轮换集群只读凭据并切回预览模式"
		}
	case "scanClusterPolicy":
		s.Summary, s.Status, s.Response = "提交集群只读扫描", "202", ref("JobID")
	case "planClusterPolicy":
		s.Summary, s.Status, s.Response = "从指定扫描结果创建 DNS 计划", "202", ref("DNSPlanAccepted")
	default:
		return s, fmt.Errorf("missing concrete contract: %s %s (%s)", route.Method, route.Path, route.Handler)
	}
	return s, nil
}

// The AST records literal error codes at the point they are returned. Include
// those of shared validation helpers and the domain errors dispatched by type.
func featureErrors(dst map[string][]string, handler string, source map[string]handlerSource) {
	include := func(helpers ...string) {
		for _, name := range helpers {
			mergeErrors(dst, source[name].Errors)
		}
	}
	switch handler {
	case "recordBatch", "setRecordGroup", "applyDNSPlan":
		include("reserveBatch", "reserveBatchTx")
		mergeErrors(dst, map[string][]string{"422": {"batch_risk_confirmation_required"}})
		switch handler {
		case "recordBatch":
			include("submitRecordBatch", "recordBatchTarget")
		case "setRecordGroup":
			include("guardDirectBatch", "recordBatchTarget", "providerError")
		case "applyDNSPlan":
			mergeErrors(dst, map[string][]string{"403": {"plan_disabled"}, "409": {"plan_expired", "plan_claimed", "plan_changed", "plan_unresolved"}, "422": {"invalid_selection", "confirmation_required"}})
		}
	case "getDNSPlan", "createDNSPlan", "reverseDNSPlan":
		mergeErrors(dst, map[string][]string{"409": {"plan_changed"}, "422": {"invalid_plan"}})
	case "configureDeploymentChecks", "recheckDeployment":
		include("checkError")
	case "setSnapshotPolicy", "acceptSnapshotBaseline", "ignoreSnapshotAlert":
		include("historyUpdate")
	case "createDDNSToken", "rotateDDNSToken":
		include("issueDDNS")
	case "beginPasskeyLogin", "beginPasskeyRegistration":
		include("passkeyRequest", "issuePasskey")
	case "finishPasskeyLogin", "finishPasskeyRegistration":
		include("passkeyRequest", "consumePasskey")
	case "saveIdentitySource", "bindIdentity", "unbindIdentity":
		include("sourceAdmin")
	case "ldapLogin", "startOIDC":
		include("loginSource")
	case "createCertificateWorkflow", "previewCertificateWorkflow", "changeWorkflowVersion", "runCertificateWorkflow", "changeWorkflowRun":
		include("workflowResponse")
	case "listAssets", "saveAsset", "setAssetReminders", "listAssetBills", "exportAssetBills", "importAssetBills":
		include("assetAccess", "assetFailure")
	case "listClusterPolicies", "getClusterPolicy", "createClusterPolicy", "setClusterMode", "rotateClusterCredentials", "scanClusterPolicy", "planClusterPolicy":
		include("clusterError")
	}
	switch handler {
	case "beginPasskeyRegistration", "revokePasskey":
		include("passkeyAllowed")
		mergeErrors(dst, map[string][]string{"403": {"verification_failed", "totp_required"}})
	case "finishPasskeyLogin":
		include("passkeyAllowed")
		mergeErrors(dst, map[string][]string{"401": {"verification_failed", "totp_required"}})
	}
}

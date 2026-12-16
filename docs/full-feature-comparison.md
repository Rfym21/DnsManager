# DnsManager 与彩虹 DNS 全量功能对照与补齐验收

核查与验收日期：2026-12-16。比较上游 netcccyun/dnsmgr 的 e10581732cf6df4551dd7d2b8bb89225363ab239；Git 基础提交 38e31c97f52d27e0f54b79fcaa6d3821a586b7d8，本项目包含当前未提交实现。再次用 git ls-remote 确认上游 main 为上述提交。UPSTREAM_COMMIT 和 README 当前基准已同步。

本轮完成此前全量审计确认的 G01–G19 共 19 组功能、入口与兼容转换补齐，并对新增路径完成自动化和浏览器验证。下表保留107项业务核查、13个模块以及原差距说明。以字段和主业务路径为验收范围；名称和平台数量不作为完整远端联调的证明。

状态：已补齐=此前差距已有实现及下列验收依据；已覆盖=原有主路径可用；本项目增强=增加的能力；行为不同=配置、资源模型或运维流程采用不同方式。行为不同项单独列明，不声称 PHP 数据结构与本项目逐字段相同。

## 19组差距闭环

|编号|功能|实现结果|验证依据|
|---|---|---|---|
|G01|平台创建新域名|按平台能力接通创建域名/Zone 的 API、网页选项和 MCP method=1；成功后登记，重复创建在写平台前拒绝。|TestManagementCreateDomainBatchAndPagination、TestMCPGlobalQuotaAndDomainCreation；浏览器检查创建选项。|
|G02|域名批量管理界面|平台域名分页勾选导入；域名列表支持备注、分类、提醒、隐藏、单域登录、删除及到期刷新；逐项返回成功和失败。|TestManagementCreateDomainBatchAndPagination、前端 management.test.tsx；浏览器批量备注真实 API 往返。|
|G03|域名筛选及到期总览|域名按账户、分类、到期状态筛选并排序；显示注册局到期日期和提醒状态，提供服务端分页。|TestManagementCreateDomainBatchAndPagination；浏览器筛选入口与列表。|
|G04|解析记录高级筛选|按平台能力显示线路、启用状态、分组、排序字段及方向，查询参数传至供应商列表适配器。|既有供应商列表协议测试；浏览器验证状态参数、线路、分组及排序控件。|
|G05|Excel 导出|增加按当前筛选导出 XLSX，分页读取记录，包含线路、TTL、优先级、权重、备注和状态；单元格按字符串写入。|TestManagementXLSXExportIsSafeAndComplete；浏览器下载流程（响应夹具）；真实 XLSX 内容由后端测试核对。|
|G06|阿里云逐记录权重界面|权重区域按主机、类型、线路加载记录，逐条编辑 0–100 权重；复用现有授权与平台接口。|TestMCPWeightsValidationAndPartialFailure、供应商权重协议；浏览器验证逐条权重请求。|
|G07|按主机名跨域名快捷改值|按主机名跨域名预览改值：优先同类型，其次 A/AAAA/CNAME 回退；优先默认线路，保留其他字段，提交异步任务并校验预览版本。|TestRecordChangeFallbackDefaultLineAndStaleExecution、TestRecordChangePrefersExactTypeAndRetainsRegionalOnlyMatch；浏览器表单。|
|G08|青云按记录值搜索漏检|青云先遍历父主机并展开子记录，再执行主机名/记录值关键词筛选，避免远端主机过滤漏检记录值。|TestQingcloudValueSearchExpandsHostsBeforeFiltering；青云记录 ID 与 zone 协议测试。|
|G09|管理员网页重置用户密码|管理员可在用户行重置密码；校验长度、记录审计，撤销目标用户会话及全部 PAT。|TestManagementPasswordResetRevokesSessionsAndTokens；浏览器重置表单与长度约束。|
|G10|审计历史查询|审计完整分页，支持操作人、域名、关键词和日期；单域会话仅查询该域名。JSON 详情搜索和动作筛选兼容三种数据库。|TestManagementAuditPaginationDomainBoundaryAndHistory（205 条）；MySQL/PostgreSQL 定向回归；浏览器审计筛选。|
|G11|业务统计概览|概览新增域名/证书到期、证书状态、部署结果、监控健康及切换、24小时切换和在线 Worker；策略概览提供运行次数和最近状态。|TestMCPMonitorStatisticsHistoryAndCleanup；浏览器总览；运行状态与切换审计同事务保存。|
|G12|资源列表筛选与分页|资源列表增加服务端关键词、域名、账户、提供商、启用/任务/证书/有效期等筛选和分页，并补齐关联元数据。|TestManagementObjectBatchAndFilters、TestMCPAccountEditsAndLegacyListFilters；SQLite/MySQL/PostgreSQL；浏览器资源列表。|
|G13|自动化与证书批量入口|自动化、证书、部署列表可多选启停、执行、删除或重置；证书可批量续期和切换自动续期，部署可批量更换证书和切换自动部署。|TestManagementObjectBatchAndFilters、MCP 批量协议、前端部分失败测试；浏览器批量状态真实 API 往返。|
|G14|手动证书原位续期|专用材料替换接口验证完整链与私钥，检查版本和在途任务；保留原证书 ID、部署关联及其他配置，更新指纹和有效期。|TestCertificateMaterialReplacementPreservesDeploymentAndRejectsStaleVersion、TestMCPCertificateExportsReplacementAndProcessLogs；浏览器证书替换真实 API 往返。|
|G15|自动化记录选择及配置|监控/定时按域名分页搜索并绑定解析记录，自动填入主机、目标和记录快照；提供结构化目标及条件容灾选择器。|前端 RecordPicker 测试、TestMCPLegacyTasksAndPartialEdits；浏览器选择记录及代理保持默认值。|
|G16|容灾策略历史与清理入口|策略切换历史按策略分页并按故障/恢复筛选，支持清理截止日期；清理业务视图时保留全局审计。切换审计与状态一并提交。|TestMCPMonitorStatisticsHistoryAndCleanup、TestManagementAuditPaginationDomainBoundaryAndHistory；浏览器历史筛选与清理真实 API。|
|G17|MCP 参数兼容及发现能力|tools/list 增加上游字段说明、类型/枚举及动作资源参数条件；转换旧任务、证书、部署、域名和列表字段，局部编辑保留省略配置。|TestMCPLegacyTasksAndPartialEdits、TestMCPAccountEditsAndLegacyListFilters；28 工具、124 上游动作名称核对；各动作继续使用 Go 资源 ID 与原生契约。|
|G18|MCP 特殊查询语义|MCP 概览返回策略统计；按策略/过程读取日志；查询全局来源额度；证书 get 经管理员专用下载接口返回 PEM、私钥及可选 PFX 并审计。|TestMCPMonitorStatisticsHistoryAndCleanup、TestMCPCertificateExportsReplacementAndProcessLogs、TestMCPGlobalQuotaAndDomainCreation；真实 Bearer JSON-RPC 请求。|
|G19|定时切换缺少保持平台代理语义|定时任务用 keep/on/off 代理模式；缺省保留观测状态，兼容旧显式 record.proxied。旧 line 参数与页面三态选项接通。|TestScheduleProxyChoicePreservesUnlessExplicit、TestMCPLegacyTasksAndPartialEdits；浏览器默认 keep。|

## 全量功能矩阵

### 身份与权限

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F001|安装初始化|安装页设置数据库和管理员|部署时配置数据库，网页创建管理员|已覆盖| / auth|
|F002|密码登录、验证码、退出|支持|支持，含失败限流和 CSRF 校验|已覆盖| / auth|
|F003|TOTP 双因素|绑定、验证、关闭|绑定、验证、关闭，错误阈值限流|已覆盖| / auth|
|F004|修改自己的密码|个人修改密码|账户安全页面支持|已覆盖| / auth|
|F005|管理员修改他人密码|编辑用户时 repwd 可重置|管理员网页/API 重置密码，撤销会话和 PAT 并审计|已补齐|G09 / users|
|F006|用户创建、启停、删除|普通用户、管理员|受限用户、管理员，保护有效管理员|已覆盖| / users|
|F007|域名级授权|指定域名权限|域名级读/写分开授权|本项目增强| / grants|
|F008|域名单独登录|域名快速登录及旧链接|临时登录链接；旧链接依赖迁移映射|行为不同| / legacy|
|F009|API 凭据管理|用户 API 开关与密钥|多个 PAT，可设作用域和到期、撤销|本项目增强| / mcp|

### 平台账户

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F010|DNS 平台范围|22 个 DNS 平台|22 个，ID 集合一致，均有工厂实现|已覆盖| / accounts|
|F011|账户新增、编辑、删除|平台凭据与备注|凭据加密，编辑保留未填密钥|已覆盖| / accounts|
|F012|连接验证及远端域名列表|校验账户并列平台域名|独立验证操作、平台域名列表|已覆盖| / accounts|
|F013|保存时远端验证|添加账户通常同步验证|保存配置与验证分开，需点验证|行为不同| / accounts|

### 域名管理

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F014|从平台登记已有域名|支持|平台列表选择或输入平台域名 ID|已覆盖| / domain|
|F015|批量登记平台域名|可勾选多个批量加入|平台列表分页勾选批量登记，逐项返回结果|已补齐|G02 / domainui|
|F016|在平台创建新域名/zone|支持平台提供创建模式|支持平台可用 API、网页及 MCP 创建并登记新域名/Zone|已补齐|G01 / domain|
|F017|备注、分类、隐藏、单域登录开关|单项设置|单项编辑；分类使用名称字符串|已覆盖| / domainui|
|F018|域名批量备注/分类/提醒/删除|列表支持多选|列表多选备注、分类、提醒、隐藏、登录、删除和刷新到期|已补齐|G02 / domainui|
|F019|账户/分类/到期筛选与排序|分类及多字段筛选、列表到期信息|账户、分类、到期筛选；排序、到期列和服务端分页|已补齐|G03 / domainui|
|F020|注册/到期日期查询及手动修改|查询日期、手动到期日期|RDAP/WHOIS 查询、单域名日期表单|已覆盖| / dates|
|F021|到期提醒|提醒天数、渠道、单域名开关|支持提醒天数、事件渠道、单域名开关|已覆盖| / dates|
|F022|删除关联任务处理|删除域名时级联清理部分任务|有引用时阻止删除，需先处理关联|行为不同| / domain|
|F023|域名分类管理|分类 ID 与域名关联|分类对象、自由文本分类及分类建议选择；内部以名称关联|行为不同| / domainui|

### DNS 记录

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F024|记录增删改及详情|按平台能力支持|按平台能力支持，含版本检测|已覆盖| / records|
|F025|记录类型及 ALIAS|常见类型、URL跳转；4个平台 ALIAS|相应类型与能力判断，ALIAS 平台集合一致|已覆盖| / recordui|
|F026|线路、TTL、优先级、备注、状态|按平台能力支持|按平台能力支持，导入和批量同样校验|已覆盖| / records|
|F027|平台记录归属与 RRset 保护|平台调用直接操作为主|校验 ID 和域名归属，保护同组其他值|本项目增强| / qing|
|F028|线路/状态/分组筛选及排序|多条件筛选与平台支持的排序|按平台能力提供线路、状态、分组及排序入口|已补齐|G04 / recordui|
|F029|批量新增、改值、启停、删除|列表及批量工具|列表支持部分动作，工具/搜索结果提供其余入口|已覆盖| / recordui|
|F030|按名称跨域名批量改类型/值|按名称匹配并回退 A/AAAA/CNAME|跨域名预览，优先同类型与默认线路，A/AAAA/CNAME 回退，异步执行并检查版本|已补齐|G07 / bulkname|
|F031|跨域名按值搜索及结果批改|跨域名搜索、批改、删除|跨域名搜索及结果批改/删除；青云同样支持记录值检索|已覆盖| / recordui|
|F032|青云多值记录按值检索|遍历父主机再读取值并匹配|遍历父主机和子记录后筛选值，协议测试覆盖原漏检场景|已补齐|G08 / qing|
|F033|Excel/CSV/JSON/BIND 导入|以表格导入为主|表格解析、预览；另有 JSON/CSV/BIND 路径|本项目增强| / imports|
|F034|记录导出|XLSX 导出|JSON 和按筛选分页导出 XLSX；XLSX 超过10万条要求缩小筛选范围|已补齐|G05 / files|
|F035|智能解析文本|识别主机、值及域名组合|预览识别、多域名分任务、能力预检|已覆盖| / smart|
|F036|公开 DNS 生效检测|查询对比实际解析|DoH 查询并匹配记录值|已覆盖| / records|
|F037|平台日志、记录分组、平台别名|支持平台有对应入口|高级区域提供平台日志、选定记录改分组和别名|已覆盖| / weightui|
|F038|阿里云权重组开关|按子域名和线路设置|高级区域可开关；REST/MCP 同样可用|已覆盖| / weightui|
|F039|阿里云每条记录权重编辑|专门权重设置弹窗|权重区域按主机/类型/线路加载并逐条修改权重|已补齐|G06 / weightui|

### Cloudflare

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F040|Custom Hostname 增删改查|支持 SSL for SaaS 主机名|含单项详情和验证记录|已覆盖| / cf|
|F041|主机名批量操作|添加/更新/删除|支持，汇总部分失败并保留 TLS 设置|已覆盖| / cfbatch|
|F042|Fallback Origin、DCV 和 TXT 自动验证|回源/委派/跨平台 TXT|支持目标域名和线路选择、DNS 同步|已覆盖| / cf|
|F043|Tunnel 创建/删除/Token|支持|支持，校验 Tunnel 所属账户|已覆盖| / cfaccount|
|F044|公网规则与 DNS 同步|维护 ingress 和 CNAME|版本保护、按 hostname/path 修改、DNS 所有权和补偿日志|本项目增强| / ingress|
|F045|CIDR 与私有主机名路由|增删查|增删查，删除校验归属|已覆盖| / cfroutes|
|F046|多账户 Account ID 自动选择|取首个账户并尝试 zone 回退|单一账户自动确定，多账户需明确配置|行为不同| / cfaccount|

### 容灾监控

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F047|ICMP/TCP/HTTP 检测|支持三类探测|支持，另有 Host、固定 IP 和响应内容配置|已覆盖| / probe|
|F048|仅通知、暂停、主备切换|对应 type=0/1/2|notify/disable/switch，含恢复阈值|已覆盖| / monitor|
|F049|条件开启解析|自动按同域名同主机的健康记录计数|显式选择关联监控和健康数量阈值|行为不同| / monitor|
|F050|探测频率与恢复判定|可设约1秒；失败和恢复共用 cycle|最短5秒；失败和恢复阈值独立|行为不同| / monitor|
|F051|Cloudflare 代理与检测代理|切换可启用平台代理、HTTP探测走代理|有对应配置和执行逻辑|已覆盖| / monitor|
|F052|记录选择器|选择域名/主机/记录|分页搜索与记录选择器，自动填入主机和检测目标|已补齐|G15 / monitorui|
|F053|24小时统计和运行状态|全局和单策略统计、运行次数、最近错误|全局与单策略概览，健康状态、运行次数、24小时切换及 Worker 状态|已补齐|G11 / dashboard|
|F054|策略历史、筛选和清理|按策略分页、动作筛选、清理旧日志|按策略分页、动作筛选及清理业务历史；保留全局审计|已补齐|G16 / monitorui|
|F055|批量启停/删除/重试|列表多选|列表多选启停、删除与执行，返回逐项结果|已补齐|G13 / objectui|

### 定时切换

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F056|一次/每日/每周/每月执行|支持|支持，按时区计算|已覆盖| / schedule|
|F057|改值/启用/暂停/删除|支持，删除限单次|均有执行逻辑|已覆盖| / schedule|
|F058|Cloudflare 代理保持选项|保持/DNS/代理三种模式|keep/on/off 三态；省略不改变当前代理，兼容旧显式选择|已补齐|G19 / scheduleui|
|F059|记录绑定与目标配置|记录选择器和目标值表单|分页记录选择器、自动填充和结构化目标表单|已补齐|G15 / scheduleui|
|F060|时区/执行预览/错过补执行|以服务器时间为主|支持时区、未来时间预览、skip/run_once|本项目增强| / schedule|
|F061|批量启停与删除|列表多选|网页与 MCP 支持批量启停、执行和删除|已补齐|G13 / objectui|

### 优选 IP

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F062|三类预置数据源|Wetest、HostMonit、xingpingcn|对应来源及协议适配|已覆盖| / optimize|
|F063|双栈、三网线路、CDN、数量和TTL|IPv4/IPv6、线路模式、CDN|双栈、默认/电信线路模式、Cloudflare/CloudFront/Gcore/EdgeOne|已覆盖| / optimize|
|F064|来源预览、额度和手动执行|额度查询、立即执行|任务预览与额度查询；MCP 另有全局来源额度查询|已覆盖| / optimize|
|F065|自定义来源 URL|主要是三类预置源|增加自定义 URL 来源|本项目增强| / optimize|
|F066|全局来源配置复用|全局来源/API密钥/周期|系统默认来源和密钥可供创建时复用；任务持有配置快照，后续全局更换不覆盖已有任务|行为不同| / optimize|

### 证书签发

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F067|9个签发渠道|9 个签发渠道|ID 集合一致，均有签发工厂|已覆盖| / cert|
|F068|ACME/EAB/自定义 ACME|内置渠道、EAB、目录URL|对应适配及账户配置|已覆盖| / cert|
|F069|云证书申请|腾讯云、阿里云、UCloud、火山|四个平台有订单/验证/下载流程及协议测试|已覆盖| / cert|
|F070|多域名/通配符/密钥档位|按 CA 限制，RSA/ECC|CA 能力校验，RSA/ECDSA 默认档位和特殊限制|已覆盖| / cert|
|F071|申请/续期/重置/吊销|相应流程|申请、续期、取消、吊销、重置及网页批量操作|已覆盖| / cert|
|F072|手动导入和 PEM/PFX 下载|导入及 PEM/PFX 获取|专用导入/下载，敏感材料单独授权|已覆盖| / certfile|
|F073|手动证书原位续期|编辑原证书替换材料、保留部署关联|专用接口原位替换手动证书材料，校验版本，保留 ID 和部署关联|已补齐|G14 / certedit|
|F074|原订单更换域名/CA/密钥|允许编辑原订单参数|主动拒绝，需新建订单再改部署关联|行为不同| / certedit|
|F075|DNS CNAME 验证委派|代理配置和检查 CNAME|委派对象、检查、签发时寻找验证目标|已覆盖| / cert|
|F076|状态/到期/账户/域名筛选|多条件筛选|服务端关键词、状态、有效期、账户/平台/域名筛选与分页|已补齐|G12 / objects|
|F077|批量续期开关/删除/重置|证书列表多选|证书列表多选续期、自动续期开关、删除和重置|已补齐|G13 / objectui|

### 证书部署

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F078|51个部署平台|51 个平台|ID集合一致，均有工厂分派及模拟协议案例|已覆盖| / deploy|
|F079|任务创建和目标配置|选择账户、证书和目标|对应选择器和按平台渲染的表单|已覆盖| / objectui|
|F080|续期触发自动部署|签发更新后计划部署|指纹变化检测和自动部署|已覆盖| / cert|
|F081|SamWaf/Kangle/EasyPanel/AxisNow|当前上游对应功能|包含版本处理、多站点/EasyPanel和指纹/UUID流程|已覆盖| / deploy|
|F082|部署窗口和明确失败重试|全局小时窗口|每任务时区、星期、时间窗口和重试策略|本项目增强| / objectui|
|F083|批量启停/重置/换证书|列表多选，含换关联证书|列表批量启停、重置、自动部署开关及换关联证书|已补齐|G13 / objectui|
|F084|SSH/FTP/本地部署和命令|支持上传和命令执行|额外要求受信目录、SSH主机校验、开启可信命令|行为不同| / deploy|

### 通知与代理

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F085|SMTP/SendCloud/阿里邮件|三类邮件渠道|对应渠道和 TLS/正文格式设置|已覆盖| / notifyui|
|F086|微信/TG/QQ/群机器人|WxPusher、TG、QQ、钉钉/企微/飞书|对应协议及模板，另有直接微信模板接口|已覆盖| / notifyui|
|F087|QQ 绑定和回调|Webhook 验证及绑定|渠道级绑定、签名校验、去重；旧路由独立兼容|已覆盖| / qq|
|F088|Webhook与自定义模板|自定义方法、请求头、模板|对应功能和结构化模板转义|已覆盖| / notify|
|F089|事件订阅和发送重试|按模块开启渠道和失败通知|按事件订阅、持久化队列、重试和去重|本项目增强| / notify|
|F090|默认/专用代理及测试|全局 HTTP/SOCKS 代理及测试|默认代理、代理对象和连接测试|已覆盖| / settings|

### API 与 MCP

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F091|原生 REST API|表单签名接口|/api/v1、OpenAPI和前端类型契约|本项目增强| / records|
|F092|旧 API 认证和整数ID|uid/timestamp/sign 和整数ID|旧路由依赖 legacy 身份及资源映射；新实例可直接用 PAT|行为不同| / legacy|
|F093|MCP初始化/通知/批量JSON-RPC|MCP JSON-RPC服务|POST /mcp，含初始化、ping、目录、通知|已覆盖| / mcp|
|F094|MCP工具及动作名称|28个工具、124个动作名|28 同名工具及全部124个上游动作名称；结果采用本项目契约|已覆盖| / mcptools|
|F095|任务参数和 schema|逐动作详细 schema 和旧字段|字段说明、类型/枚举及资源条件；旧字段转换、局部编辑保留；原生 body/query 可用|已补齐|G17 / mcpschema|
|F096|概览/日志/额度查询语义|统计、按策略/过程取日志、全局额度|策略概览统计、策略历史、processid 日志和全局来源额度|已补齐|G18 / mcptools|
|F097|证书私钥和PFX获取|get可返回私钥，include_pfx返回PFX|管理员 get 通过专用下载返回完整链、私钥和可选 PFX，并记录下载审计|已补齐|G18 / mcptools|
|F098|批量权重及Tunnel单规则|对应批量和单规则动作|有专项转换、部分失败、DNS同步测试|已覆盖| / mcp|

### 系统与运维

|编号|功能|彩虹 DNS|当前本项目|判定|差距组 / 证据|
|---|---|---|---|---|---|
|F099|首页业务统计|到期、容灾、部署等状态细分|域名和证书到期、签发/部署状态、健康及切换、24小时统计和在线 Worker|已补齐|G11 / dashboard|
|F100|操作日志查询|用户/关键词/域名筛选和分页|分页、操作人/关键词/域名/日期筛选；单域会话限定可见范围|已补齐|G10 / audit|
|F101|在线更新生命周期|PHP包覆盖，刷新自动升级数据库，支持镜像开关|验证包及SHA256、备份旧二进制；重启run自动迁移，无同等镜像开关|行为不同| / update|
|F102|Cron和运行方式|网页配置CLI/访问Cron，容灾独立进程|run同进程常驻Worker；旧 /cron 仅兼容调度，仍由Worker执行|行为不同| / legacycron|
|F103|主题、手机布局、页面搜索|传统后台主题及响应式页面|亮/暗主题、移动导航、键盘命令面板|本项目增强| / settings|
|F104|缓存清理|网页清空应用缓存|无等价按钮，运行方式不依赖同一套PHP缓存|行为不同| / settings|
|F105|SQLite容灾及数据库选择|MySQL/SQLite，SQLite禁用容灾|MySQL/PostgreSQL/SQLite，SQLite有容灾执行路径|本项目增强| / sqlite|
|F106|备份/恢复/本机身份恢复|没有相同的Go数据归档CLI|加密备份、恢复dry-run、本机身份恢复|本项目增强| / backup|
|F107|任务中断恢复和外部结果核对|主要依赖进程和订单状态|队列租约、checkpoint、unknown核对、幂等和资源锁|本项目增强| / monitor|

## 平台逐项清单

目录与工厂注册核查为22个DNS平台、9个签发渠道、51个部署平台。现有平台协议测试包通过；所有子产品、权限组合、平台版本的真实账户联调未包含在本次验证中。

### DNS：22 个

|ID|名称|目录及实现|
|---|---|---|
|aliyun|阿里云|双方目录一致；已注册且有工厂分派|
|aliyunesa|阿里云ESA|双方目录一致；已注册且有工厂分派|
|aws|AWS Route 53|双方目录一致；已注册且有工厂分派|
|baidu|百度云|双方目录一致；已注册且有工厂分派|
|bt|宝塔域名|双方目录一致；已注册且有工厂分派|
|cloudflare|Cloudflare|双方目录一致；已注册且有工厂分派|
|dnsla|DNSLA|双方目录一致；已注册且有工厂分派|
|dnsmgr|同系统对接|双方目录一致；已注册且有工厂分派|
|dnspod|腾讯云|双方目录一致；已注册且有工厂分派|
|dynv6|dynv6|双方目录一致；已注册且有工厂分派|
|goedge|GoEdge智能DNS|双方目录一致；已注册且有工厂分派|
|henet|HE DNS|双方目录一致；已注册且有工厂分派|
|huawei|华为云|双方目录一致；已注册且有工厂分派|
|huoshan|火山引擎|双方目录一致；已注册且有工厂分派|
|jdcloud|京东云|双方目录一致；已注册且有工厂分派|
|namesilo|NameSilo|双方目录一致；已注册且有工厂分派|
|powerdns|PowerDNS|双方目录一致；已注册且有工厂分派|
|qingcloud|青云|双方目录一致；已注册且有工厂分派|
|spaceship|Spaceship|双方目录一致；已注册且有工厂分派|
|technitium|Technitium|双方目录一致；已注册且有工厂分派|
|tencenteo|腾讯云EO|双方目录一致；已注册且有工厂分派|
|west|西部数码|双方目录一致；已注册且有工厂分派|

### 签发：9 个

|ID|名称|目录及实现|
|---|---|---|
|aliyun|阿里云免费SSL|双方目录一致；已注册且有工厂分派|
|customacme|自定义ACME|双方目录一致；已注册且有工厂分派|
|google|Google SSL|双方目录一致；已注册且有工厂分派|
|huoshan|火山引擎证书|双方目录一致；已注册且有工厂分派|
|letsencrypt|Let's Encrypt|双方目录一致；已注册且有工厂分派|
|litessl|LiteSSL|双方目录一致；已注册且有工厂分派|
|tencent|腾讯云免费SSL|双方目录一致；已注册且有工厂分派|
|ucloud|UCloud免费SSL|双方目录一致；已注册且有工厂分派|
|zerossl|ZeroSSL|双方目录一致；已注册且有工厂分派|

### 部署：51 个

|ID|名称|目录及实现|
|---|---|---|
|acepanel|AcePanel|双方目录一致；已注册且有工厂分派|
|aliyun|阿里云|双方目录一致；已注册且有工厂分派|
|amh|AMH面板|双方目录一致；已注册且有工厂分派|
|aws|AWS|双方目录一致；已注册且有工厂分派|
|axisnow|AxisNow|双方目录一致；已注册且有工厂分派|
|baidu|百度云|双方目录一致；已注册且有工厂分派|
|baishan|白山云|双方目录一致；已注册且有工厂分派|
|btpanel|宝塔面板|双方目录一致；已注册且有工厂分派|
|btwaf|堡塔云WAF|双方目录一致；已注册且有工厂分派|
|btwin|宝塔Win极速版|双方目录一致；已注册且有工厂分派|
|cachefly|Cachefly|双方目录一致；已注册且有工厂分派|
|cdnfly|Cdnfly|双方目录一致；已注册且有工厂分派|
|cloudpanel|CloudPanel|双方目录一致；已注册且有工厂分派|
|ctyun|天翼云|双方目录一致；已注册且有工厂分派|
|directadmin|DirectAdmin|双方目录一致；已注册且有工厂分派|
|doge|多吉云|双方目录一致；已注册且有工厂分派|
|fnos|飞牛OS|双方目录一致；已注册且有工厂分派|
|ftp|FTP服务器|双方目录一致；已注册且有工厂分派|
|gcore|Gcore|双方目录一致；已注册且有工厂分派|
|goedge|GoEdge|双方目录一致；已注册且有工厂分派|
|huawei|华为云|双方目录一致；已注册且有工厂分派|
|huoshan|火山引擎|双方目录一致；已注册且有工厂分派|
|k8s|K8S|双方目录一致；已注册且有工厂分派|
|kangle|Kangle用户|双方目录一致；已注册且有工厂分派|
|kangleadmin|Kangle管理员|双方目录一致；已注册且有工厂分派|
|ksyun|金山云|双方目录一致；已注册且有工厂分派|
|kuocai|括彩云|双方目录一致；已注册且有工厂分派|
|lecdn|LeCDN|双方目录一致；已注册且有工厂分派|
|local|复制到本机|双方目录一致；已注册且有工厂分派|
|lucky|Lucky|双方目录一致；已注册且有工厂分派|
|mwpanel|MW面板|双方目录一致；已注册且有工厂分派|
|nginxproxymanager|Nginx Proxy Manager|双方目录一致；已注册且有工厂分派|
|opanel|1Panel|双方目录一致；已注册且有工厂分派|
|proxmox|Proxmox VE|双方目录一致；已注册且有工厂分派|
|qiniu|七牛云|双方目录一致；已注册且有工厂分派|
|qzyun|全栈云|双方目录一致；已注册且有工厂分派|
|rainyun|雨云|双方目录一致；已注册且有工厂分派|
|ratpanel|耗子面板|双方目录一致；已注册且有工厂分派|
|s3storage|S3存储|双方目录一致；已注册且有工厂分派|
|safeline|雷池WAF|双方目录一致；已注册且有工厂分派|
|samwaf|SamWaf|双方目录一致；已注册且有工厂分派|
|ssh|SSH服务器|双方目录一致；已注册且有工厂分派|
|synology|群晖面板|双方目录一致；已注册且有工厂分派|
|tencent|腾讯云|双方目录一致；已注册且有工厂分派|
|ucloud|UCloud|双方目录一致；已注册且有工厂分派|
|unicloud|uniCloud|双方目录一致；已注册且有工厂分派|
|upyun|又拍云|双方目录一致；已注册且有工厂分派|
|uusec|南墙WAF|双方目录一致；已注册且有工厂分派|
|wangsu|网宿科技|双方目录一致；已注册且有工厂分派|
|west|西部数码|双方目录一致；已注册且有工厂分派|
|xp|小皮面板|双方目录一致；已注册且有工厂分派|

## 验证范围与结果

- 8 个测试文件、31 项；lint、TypeScript 与 Vite 构建通过。
- go vet ./...、go test -race -count=1 -p 1 ./...、CLI 构建通过。
- contracts --write/--check 及 git diff --check 通过。
- 独立 MySQL 8.4 与 PostgreSQL 18 容器：store/automation 跨方言用例及 HTTP/MCP/材料替换/批改定向回归通过。完整 Go 回归默认使用隔离 SQLite。
- 本机 Chrome/Playwright：证书密钥、Kangle 标签/EasyPanel、SamWaf、PAT/MCP、在线更新；域名/对象批量真实 API、手动证书替换、历史清理、记录选择器、筛选、密码表单、权重请求、XLSX 下载、按名称改值表单；移动、桌面、主题及路由刷新；未捕获控制台错误。
- 第三方供应商使用本地协议夹具；未使用真实凭据签发或部署，未运行上游 PHP 全站。Kettu browser_navigate 已尝试，当前无桌面连接，故使用本机 Chrome 验收。

在线更新还在隔离实例使用真实 GitHub 发布包验证2.20到2.21的包校验、安装和旧二进制保留；测试涵盖错误校验和归档路径拒绝。所有数据库及网页数据均为隔离验收数据，生产实例未作迁移、更新或重启。

## 保留的使用差异

- 资源 ID 使用本项目查询返回的 ID；平台记录、Tunnel 等仍使用其平台 ID。MCP 兼容已列出的旧字段，原生请求体和结果以 OpenAPI、tools/list 为准。批量及签发/部署的异步结果在任务中心查询。
- 旧 API 的整数 ID 和历史登录链接依赖 legacy 映射；新实例直接使用 PAT。保存账户和验证连接分开操作。
- 自动签发订单更换域名、CA、密钥参数需新建订单并调整部署关联；手动导入证书已支持原位替换。有关联时删除被阻止，需先处理引用。
- 条件容灾显式选择关联监控；探测最短5秒，失败/恢复阈值独立配置。Cloudflare 多账户需明确 Account ID。
- 优选默认来源在创建时复用，已有任务保留配置快照；更换默认密钥后需更新已有任务。
- 在线更新替换本仓库 Go 发布包；重启 dnsmgr run 时自动迁移表结构；拆分部署停止 API/Worker 后执行 dnsmgr migrate 并重启。开发构建只检查，容器按镜像升级。数据库结构迁移不导入旧 PHP 业务数据。
- Worker 常驻执行，PHP 缓存清理按钮没有对应运行依赖；本地/SSH/FTP部署按受信目录及命令配置使用。

## 代码证据索引

|证据键|本项目当前源码|固定上游源码|
|---|---|---|
|auth|[server/internal/httpapi/identity.go:72](../server/internal/httpapi/identity.go)|[app/controller/Auth.php:12](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Auth.php#L12)|
|users|[server/internal/httpapi/management.go:214](../server/internal/httpapi/management.go)|[app/controller/User.php:50](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/User.php#L50)|
|grants|[server/internal/httpapi/identity.go:409](../server/internal/httpapi/identity.go)|[app/controller/User.php:88](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/User.php#L88)|
|accounts|[server/internal/httpapi/resources.go:84](../server/internal/httpapi/resources.go)|[app/controller/Domain.php:78](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Domain.php#L78)|
|domain|[server/internal/httpapi/resources.go:301](../server/internal/httpapi/resources.go)|[app/controller/Domain.php:267](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Domain.php#L267)|
|domainui|[web/src/pages/domains.tsx:10](../web/src/pages/domains.tsx)|[app/view/domain/domain.html:162](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/view/domain/domain.html#L162)|
|dates|[server/internal/httpapi/domaininfo.go:14](../server/internal/httpapi/domaininfo.go)|[app/service/ExpireNoticeService.php:27](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/service/ExpireNoticeService.php#L27)|
|records|[server/internal/httpapi/resources.go:473](../server/internal/httpapi/resources.go)|[app/controller/Domain.php:505](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Domain.php#L505)|
|recordui|[web/src/pages/records.tsx:18](../web/src/pages/records.tsx)|[app/view/domain/record.html:193](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/view/domain/record.html#L193)|
|weightui|[web/src/components/weight-records.tsx:7](../web/src/components/weight-records.tsx)|[app/view/domain/weight.html:14](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/view/domain/weight.html#L14)|
|extra|[server/internal/httpapi/dns_extra.go:16](../server/internal/httpapi/dns_extra.go)|[app/controller/Domain.php:1225](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Domain.php#L1225)|
|files|[server/internal/httpapi/exports.go:13](../server/internal/httpapi/exports.go)|[app/view/domain/record.html:745](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/view/domain/record.html#L745)|
|imports|[server/internal/httpapi/imports.go:49](../server/internal/httpapi/imports.go)|[app/controller/Domain.php:990](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Domain.php#L990)|
|smart|[web/src/components/smart-records.tsx:10](../web/src/components/smart-records.tsx)|[app/controller/Domain.php:1158](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Domain.php#L1158)|
|bulkname|[server/internal/httpapi/record_changes.go:1](../server/internal/httpapi/record_changes.go)|[app/controller/Domain.php:1022](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Domain.php#L1022)|
|qing|[server/internal/providers/dns/qingcloud.go:116](../server/internal/providers/dns/qingcloud.go)|[app/view/domain/record_search.html:222](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/view/domain/record_search.html#L222)|
|cf|[server/internal/httpapi/cloudflare.go:192](../server/internal/httpapi/cloudflare.go)|[app/controller/Cloudflare.php:40](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Cloudflare.php#L40)|
|cfbatch|[server/internal/httpapi/cloudflare_hostnames.go:22](../server/internal/httpapi/cloudflare_hostnames.go)|[app/controller/Cloudflare.php:243](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Cloudflare.php#L243)|
|ingress|[server/internal/httpapi/cloudflare_tunnel.go:119](../server/internal/httpapi/cloudflare_tunnel.go)|[app/controller/Cloudflare.php:559](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Cloudflare.php#L559)|
|cfroutes|[server/internal/httpapi/cloudflare.go:623](../server/internal/httpapi/cloudflare.go)|[app/controller/Cloudflare.php:690](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Cloudflare.php#L690)|
|cfaccount|[server/internal/httpapi/cloudflare.go:421](../server/internal/httpapi/cloudflare.go)|[app/service/CloudflareEnhanceService.php:44](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/service/CloudflareEnhanceService.php#L44)|
|objects|[server/internal/httpapi/resources.go:494](../server/internal/httpapi/resources.go)|[app/controller/Cert.php:219](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Cert.php#L219)|
|objectui|[web/src/pages/objects.tsx:28](../web/src/pages/objects.tsx)|[app/view/cert/deploytask.html:40](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/view/cert/deploytask.html#L40)|
|monitor|[server/internal/automation/runner.go:397](../server/internal/automation/runner.go)|[app/service/TaskRunner.php:45](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/service/TaskRunner.php#L45)|
|probe|[server/internal/automation/probe.go:22](../server/internal/automation/probe.go)|[app/view/dmonitor/taskform.html:73](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/view/dmonitor/taskform.html#L73)|
|monitorui|[web/src/components/management.tsx:31](../web/src/components/management.tsx)|[app/controller/Dmonitor.php:227](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Dmonitor.php#L227)|
|schedule|[server/internal/automation/schedule.go:11](../server/internal/automation/schedule.go)|[app/service/ScheduleService.php:34](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/service/ScheduleService.php#L34)|
|scheduleui|[web/src/pages/objects.tsx:1](../web/src/pages/objects.tsx)|[app/view/schedule/staskform.html:39](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/view/schedule/staskform.html#L39)|
|optimize|[server/internal/automation/optimization_sources.go:22](../server/internal/automation/optimization_sources.go)|[app/service/OptimizeService.php:12](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/service/OptimizeService.php#L12)|
|cert|[server/internal/automation/certificates.go:32](../server/internal/automation/certificates.go)|[app/controller/Cert.php:294](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Cert.php#L294)|
|certedit|[server/internal/httpapi/certificates.go:108](../server/internal/httpapi/certificates.go)|[app/controller/Cert.php:107](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Cert.php#L107)|
|certfile|[server/internal/httpapi/certificates.go:108](../server/internal/httpapi/certificates.go)|[app/controller/Cert.php:309](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Cert.php#L309)|
|deploy|[server/internal/providers/deploy/factory.go:10](../server/internal/providers/deploy/factory.go)|[app/lib/DeployHelper.php:9](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/lib/DeployHelper.php#L9)|
|notify|[server/internal/notifications/sender.go:37](../server/internal/notifications/sender.go)|[app/utils/MsgNotice.php:9](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/utils/MsgNotice.php#L9)|
|notifyui|[web/src/lib/notifications.ts:3](../web/src/lib/notifications.ts)|[app/view/system/noticeset.html:11](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/view/system/noticeset.html#L11)|
|qq|[server/internal/httpapi/qqbot.go:53](../server/internal/httpapi/qqbot.go)|[app/controller/Qqbot.php:12](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Qqbot.php#L12)|
|mcp|[server/internal/httpapi/mcp.go:32](../server/internal/httpapi/mcp.go)|[app/lib/mcp/McpServer.php:5](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/lib/mcp/McpServer.php#L5)|
|mcptools|[server/internal/httpapi/mcp_queries.go:46](../server/internal/httpapi/mcp_queries.go)|[app/lib/mcp/tools/task.php:14](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/lib/mcp/tools/task.php#L14)|
|mcpschema|[server/internal/httpapi/mcp_schema.go:16](../server/internal/httpapi/mcp_schema.go)|[app/lib/mcp/tools/task.php:81](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/lib/mcp/tools/task.php#L81)|
|legacy|[server/internal/httpapi/legacy.go:50](../server/internal/httpapi/legacy.go)|[app/middleware/AuthApi.php:11](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/middleware/AuthApi.php#L11)|
|legacycron|[server/internal/httpapi/legacy_external.go:33](../server/internal/httpapi/legacy_external.go)|[app/controller/System.php:143](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/System.php#L143)|
|audit|[server/internal/httpapi/observability.go:59](../server/internal/httpapi/observability.go)|[app/controller/User.php:170](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/User.php#L170)|
|dashboard|[server/internal/httpapi/observability.go:253](../server/internal/httpapi/observability.go)|[app/controller/Index.php:14](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Index.php#L14)|
|settings|[web/src/components/settings-editor.tsx:12](../web/src/components/settings-editor.tsx)|[app/controller/System.php:18](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/System.php#L18)|
|update|[server/internal/httpapi/update.go:141](../server/internal/httpapi/update.go)|[app/controller/System.php:176](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/System.php#L176)|
|sqlite|[server/internal/automation/worker.go:41](../server/internal/automation/worker.go)|[app/controller/Dmonitor.php:19](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Dmonitor.php#L19)|
|backup|[server/cmd/dnsmgr/backup.go:16](../server/cmd/dnsmgr/backup.go)|[app/controller/Install.php:21](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/app/controller/Install.php#L21)|

补齐实现文件：

- G01：[server/internal/httpapi/resources.go](../server/internal/httpapi/resources.go), [web/src/pages/domains.tsx](../web/src/pages/domains.tsx)
- G02：[server/internal/httpapi/management.go](../server/internal/httpapi/management.go), [web/src/components/import-zones.tsx](../web/src/components/import-zones.tsx), [web/src/components/management.tsx](../web/src/components/management.tsx)
- G03：[server/internal/httpapi/management.go](../server/internal/httpapi/management.go), [web/src/pages/domains.tsx](../web/src/pages/domains.tsx)
- G04：[web/src/pages/records.tsx](../web/src/pages/records.tsx), [server/internal/httpapi/dns_extra.go](../server/internal/httpapi/dns_extra.go)
- G05：[server/internal/httpapi/exports.go](../server/internal/httpapi/exports.go), [web/src/pages/records.tsx](../web/src/pages/records.tsx)
- G06：[web/src/components/weight-records.tsx](../web/src/components/weight-records.tsx), [server/internal/httpapi/dns_extra.go](../server/internal/httpapi/dns_extra.go)
- G07：[server/internal/httpapi/record_changes.go](../server/internal/httpapi/record_changes.go), [web/src/components/change-by-name.tsx](../web/src/components/change-by-name.tsx), [server/internal/automation/runner.go](../server/internal/automation/runner.go)
- G08：[server/internal/providers/dns/qingcloud.go](../server/internal/providers/dns/qingcloud.go), [server/internal/providers/dns/value_search_test.go](../server/internal/providers/dns/value_search_test.go)
- G09：[server/internal/httpapi/management.go](../server/internal/httpapi/management.go), [web/src/components/user-reset.tsx](../web/src/components/user-reset.tsx)
- G10：[server/internal/httpapi/observability.go](../server/internal/httpapi/observability.go), [web/src/pages/audit.tsx](../web/src/pages/audit.tsx)
- G11：[server/internal/httpapi/observability.go](../server/internal/httpapi/observability.go), [server/internal/httpapi/resources.go](../server/internal/httpapi/resources.go), [web/src/pages/dashboard.tsx](../web/src/pages/dashboard.tsx), [server/internal/store/runtime.go](../server/internal/store/runtime.go)
- G12：[server/internal/httpapi/object_list.go](../server/internal/httpapi/object_list.go), [server/internal/httpapi/management.go](../server/internal/httpapi/management.go), [web/src/pages/objects.tsx](../web/src/pages/objects.tsx)
- G13：[server/internal/httpapi/management.go](../server/internal/httpapi/management.go), [web/src/components/management.tsx](../web/src/components/management.tsx), [web/src/pages/objects.tsx](../web/src/pages/objects.tsx)
- G14：[server/internal/httpapi/certificates.go](../server/internal/httpapi/certificates.go), [web/src/components/management.tsx](../web/src/components/management.tsx)
- G15：[web/src/components/management.tsx](../web/src/components/management.tsx), [web/src/pages/objects.tsx](../web/src/pages/objects.tsx)
- G16：[server/internal/httpapi/observability.go](../server/internal/httpapi/observability.go), [server/internal/store/runtime.go](../server/internal/store/runtime.go), [web/src/components/management.tsx](../web/src/components/management.tsx)
- G17：[server/internal/httpapi/mcp_schema.go](../server/internal/httpapi/mcp_schema.go), [server/internal/httpapi/mcp_inputs.json](../server/internal/httpapi/mcp_inputs.json), [server/internal/httpapi/mcp_legacy_objects.go](../server/internal/httpapi/mcp_legacy_objects.go), [server/internal/httpapi/mcp_lists.go](../server/internal/httpapi/mcp_lists.go)
- G18：[server/internal/httpapi/mcp_queries.go](../server/internal/httpapi/mcp_queries.go), [server/internal/httpapi/optimization_defaults.go](../server/internal/httpapi/optimization_defaults.go), [server/internal/httpapi/certificates.go](../server/internal/httpapi/certificates.go)
- G19：[server/internal/automation/runner.go](../server/internal/automation/runner.go), [server/internal/httpapi/mcp_legacy_objects.go](../server/internal/httpapi/mcp_legacy_objects.go), [web/src/pages/objects.tsx](../web/src/pages/objects.tsx)

## 原差距记录

以下保留首次比较的发现，当前状态以实现结果和上表为准。

|编号|首次审计发现|当前状态|
|---|---|---|
|G01|适配器有 CreateDomain，API/UI/MCP 没有接通平台侧创建模式。|已补齐；见上表实现和验证|
|G02|批量导入、备注、分类、提醒、删除和刷新到期缺多选界面；部分 MCP 批量动作已有。|已补齐；见上表实现和验证|
|G03|只有域名/备注搜索；缺账户、分类、到期状态筛选及到期列。|已补齐；见上表实现和验证|
|G04|后端支持部分线路、分组、状态及排序参数；主页面只有文字和类型筛选。|已补齐；见上表实现和验证|
|G05|可导入 Excel，导出仅 JSON；上游可导出 XLSX。|已补齐；见上表实现和验证|
|G06|界面只有权重组开关，阿里云普通记录表单不显示逐条权重；REST/MCP 可设置。|已补齐；见上表实现和验证|
|G07|上游可回退匹配 A/AAAA/CNAME 并优先默认线路；当前 MCP 仅改同类型默认线路，UI 需搜索后逐项编辑。|已补齐；见上表实现和验证|
|G08|值关键词被作为主机名 search_word 发送，可能先排除包含该值的主机。协议夹具已复现。|已补齐；见上表实现和验证|
|G09|用户 PATCH 不接收密码，需本机 recover CLI。|已补齐；见上表实现和验证|
|G10|固定最近 200 条，缺翻页及用户/关键词筛选；单域名登录无法读取审计 API。|已补齐；见上表实现和验证|
|G11|总览仅五项数量；缺容灾运行/24小时切换、证书到期及部署成功失败细分。|已补齐；见上表实现和验证|
|G12|对象列表返回全部，忽略 search/status/page_size；前端仅名称/ID本地搜索。|已补齐；见上表实现和验证|
|G13|对象表缺多选启停、删除、重置和换关联证书；部分 MCP 批量动作已有。|已补齐；见上表实现和验证|
|G14|PATCH 忽略新 fullchain/private_key，仍返回成功；专用导入仅能新建。|已补齐；见上表实现和验证|
|G15|监控需手填记录 ID，定时任务还需目标记录 JSON；上游可选择记录并自动填充。|已补齐；见上表实现和验证|
|G16|有通用任务日志；缺按策略完整切换历史、动作筛选和清理页面，任务列表仅最近 100 条。|已补齐；见上表实现和验证|
|G17|28 个工具名称对齐；任务旧字段 did/rr/recordid/checktype 等未完整转换，schema 主要描述通用 body/query。|已补齐；见上表实现和验证|
|G18|overview 返回对象列表；策略日志与 processid 日志要求 job_id；全局余额要求任务 id；证书 get 无私钥/PFX。|已补齐；见上表实现和验证|
|G19|更新目标的 proxied 使用普通 bool，省略时写入 false；上游可保持原代理状态。|已补齐；见上表实现和验证|

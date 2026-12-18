# 上游功能核对与验收

范围说明：本文件记录近期增量的实现与验收。2026-12-16 的[全量功能对照与补齐验收](full-feature-comparison.md)核查 107 项业务，并记录此前发现的 19 组差距的实现和验证结果。参数、配置与运维差异，以及真实平台联调边界均在该报告中列明。

## 2026-12-18 · Dynadot

同步上游 [#605](https://github.com/netcccyun/dnsmgr/pull/605)，基准更新为 [`24c9e1a`](https://github.com/netcccyun/dnsmgr/commit/24c9e1af7c0950a8d225666fcae5c0748397882a)。支持账户验证、域名列表和导入、解析记录增删改查，以及显性和隐性 URL 转发。域名需已使用 Dynadot DNS。TTL 由整个域名共享，单条编辑中的 `1` 表示保留现有 TTL。

本地协议测试覆盖账户和记录查询、整组写回时保留无关记录、更新后的记录 ID、平台错误和结果未确认。浏览器通过隔离 SQLite 实例和模拟 Dynadot API 验证账户、域名导入和记录管理。使用真实账户的联调仍未进行。

## 2026-12-16 · 前次核对

上次从 `b42dbcf` 对齐到 `e105817`，完成以下功能补齐和验证。

本项目已有多用户、逐域名权限、DNS 管理、旧 API、Cloudflare 增强、监控容灾、定时切换、优选 IP、证书签发与部署、通知、持久化任务及 SQLite 支持。本次在这些模块上补齐上游新增功能，并修正验证过程中发现的问题。

| 上游功能或修复 | 本项目行为 | 实现与验证位置 |
| --- | --- | --- |
| MCP 接口 | 同名 28 个工具；按 Scoped PAT 权限返回目录，内部调用现有 REST 的授权、审计、校验及资源锁 | server/internal/httpapi/mcp*.go；TestMCPToolAccessAndDispatch、TestMCPOrderDefaultsAndActions |
| MCP 批量与特殊动作 | 域名批量操作逐项继续；解析记录兼容常用旧字段；权重映射先全量校验，部分失败逐项返回 | mcp_actions.go、mcp_protocol_test.go；TestMCPWeightsValidationAndPartialFailure |
| MCP Cloudflare 操作 | 单条 Tunnel 规则按 hostname 和 path 定位；保留其他规则与配置，检查版本并同步 DNS；批量 Hostname 支持扁平 TLS 参数 | TestMCPCloudflareIngressPathAndDNSOwnership、TestMCPCloudflareHostnameBatchArguments |
| 在线更新 | 管理员检查本仓库稳定版；匹配系统和架构，校验 SHA256、包内版本及归档路径，替换二进制并保留 .previous | server/internal/httpapi/update*.go、web/src/pages/update.tsx；TestUpdateIntegrityAndInstall、TestReleaseArchivePaths |
| SamWaf 自动部署 | 检测版本，新增后按证书序列号分页定位 ID，保存 ID 供后续续期部署 | server/internal/providers/deploy/samwaf.go；TestSamWafIdentityAndAxisNowReuse |
| Kangle 多站点和 EasyPanel | 管理员支持多个网站用户名、去重、每站独立 Cookie 会话、分项失败，以及面板自身证书 | legacy_panels.go、catalog.go；TestKangleMultipleSitesUseIndependentSessions；浏览器检查 |
| 部署字段标签输入及点击编辑 | 支持粘贴拆分、去重、计数、点击编辑、回车和删除；覆盖上游标记的多目标字段 | web/src/components/tag-field.tsx、provider-fields.tsx；provider-fields.test.tsx；浏览器检查 |
| AxisNow 续期上传 | 核对现有 UUID 的证书指纹；相同证书复用，续期或无法核实时重新上传并保存新 UUID | server/internal/providers/deploy/cdn.go；renewal_test.go、protocol_test.go |
| ALIAS 记录 | 按平台能力提供单条、批量、导入和智能解析校验；PowerDNS 自动处理完整域名结尾 | providers/dns/types.go、registry.go、powerdns.go；TestALIASPolicyAndPowerDNSRoundTrip；前端能力测试 |
| 按记录值搜索和批量删除 | 跨域名分页搜索结果可勾选记录，在原域名内批量编辑或删除，显示任务结果 | web/src/pages/tools.tsx、components/search-batch.tsx；既有 record-batches API 与任务执行测试 |
| Record ID 校验 | 校验相关平台 ID 格式，青云两段 ID 和 zone，华为写入前核对 zone | providers/dns/record_policy_test.go；TestRecordIdentifiersAndZoneOwnership |
| 证书密钥档位 | 按 CA 能力提供 RSA-3072、RSA-4096、ECDSA P-384 等选项，受限平台使用其支持的档位；新订单持久化默认值 | providers/cert/cloud.go、acme.go、httpapi/object_configuration.go；TestIssuerOrderKeyPreferences、TestCloudIssuerRejectsUnsupportedKeyBeforeWrites；浏览器检查 |
| 断点恢复保留原签发密钥 | ACME 继续使用 checkpoint 内的私钥；已有云订单恢复时保留已保存的密钥长度 | providers/cert/acme.go、cloud.go；TestACMECheckpointResume、TestCloudIssuerFlows |
| TOTP 错误次数限制 | 第五次失败立即触发限流并要求重新登录 | httpapi/identity.go、web/src/pages/auth.tsx；TestLoginTOTPFailureLimit |
| QQ 回调校验 | 支持数字事件时间；限制验证文本长度并拒绝错误结构 | httpapi/qqbot.go、qqbot_test.go |
| SQLite 即时任务领取 | 对齐数据库时间精度，刚提交的即时任务可被 Worker 领取 | store/jobs.go；store 与 automation 全包测试 |
| 安装资源与 PHP 环境修复 | 本项目使用本地构建并嵌入的 React 资源；无需 PHP、Composer、Swoole 或安装页外部 CDN | web/index.html、server/internal/webui；TestEmbeddedFrontend；前端构建 |

## 参数与部署差异

MCP 的资源 ID 使用本项目 UUID。动作名与常用旧参数有兼容转换，完整请求体和筛选字段以 server/openapi.json 及 tools/list 描述为准。异步变更通过任务中心查看结果。它不提供 PHP 内部数据结构的逐字段兼容保证。

在线更新面向本仓库的 Go 发布包。开发构建仅检查版本。安装后使用 dnsmgr run 重启会先自动升级表结构，再启动 API 和 Worker；拆分部署仍可停止两者、手动执行 dnsmgr migrate 后再启动。容器按镜像升级。旧实例业务数据仍由用户自行迁移，数据库结构升级命令不会导入旧实例。

## 本次验证

- 前端：8 个测试文件、31 项测试通过；ESLint、TypeScript 和 Vite 构建通过。
- 后端：go vet ./...、go test -race -p 1 ./...、CLI 构建通过。
- 契约：contracts --check 确认 OpenAPI 与 TypeScript 生成结果一致；git diff --check 通过。
- 协议：从 /mcp 真实 Bearer 请求进入，覆盖工具权限、批量权重、Tunnel 配置冲突、同名不同路径、DNS 所有权清理、TLS 参数合并及部分失败。
- 浏览器：本机 Chrome 检查证书密钥默认值、Kangle 标签编辑、EasyPanel、SamWaf、PAT/MCP、更新页路由刷新、深色主题与 390×844 布局；控制台无错误。最终构建的运行实例完成 MCP 初始化、目录查询、平台查询和测试凭据撤销。
- 更新：隔离实例曾使用真实 GitHub 发布包验证 2.20 到 2.21 安装及旧版保留；协议测试另覆盖校验失败、重复安装与危险路径拒绝。

本轮还通过手动证书原位替换及部署关联保留、青云值搜索、定时代理三态、205条审计分页及单域权限、MCP旧任务与局部编辑、策略统计/历史、全局额度及证书导出的定向测试。浏览器验证了域名和对象批量操作的真实 API 往返、证书替换、切换历史清理、记录选择器、管理筛选、密码表单、权重请求、XLSX 下载及跨域名改值入口。

完整后端竞态回归使用隔离 SQLite；另启动独立 MySQL 8.4 与 PostgreSQL 18 容器，通过 store/automation 跨方言用例及 HTTP/MCP/证书材料替换/跨域改值的定向回归。MySQL 验收发现的审计 JSON 格式差异已修复，三种数据库对应查询均通过。第三方平台测试使用本地协议服务器，尚未以真实平台凭据执行签发或部署，未运行上游 PHP 全站。Kettu 浏览器因当前会话无桌面连接而不可用，已尝试 browser_navigate，页面检查使用了本机 Chrome。生产实例未作迁移、升级或重启。

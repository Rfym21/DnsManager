# DnsManager 功能开发计划

规划基线为 v2.3.3（`8dffbb5`），2026-12-25 编制。以下保留立项时的范围、排期和验收标准。当前工作区已集成 M0–M7，实测结果、尚未验证的场景和停用步骤见 [隔离验收与回退](acceptance.md)。公开分发待权利人确认，真实平台试点尚未开始。

> 从只读跨云对照开始，分开发布新增与更新，证书核验并行推进。优先让用户在写入前知道影响范围，在写入后知道线上实际结果。

## 1. 交付范围与排期

建议先承诺 M0 和 M1，验收点为 T16。M2 分两次启用，T24 只允许新增缺失记录，T27 才验收显式更新与恢复。M3 的线上证书核验可并行。M4 复用首版的快照、比较和恢复能力。

| 累计交付范围 | 任务数 | 人日 | 一人串行 | 两人分工 |
|---|---|---|---|---|
| 仅交付首个只读版本 | 10 | 24–38 | 6–10 周 | 第 5–6 周 |
| P0 完成 | 26 | 71–114 | 18–29 周 | 第 11–16 周 |
| P1 完成 | 41 | 123–200 | 31–50 周 | 第 18–29 周 |
| 全部完成 | 46 | 140–228 | 35–57 周 | 第 21–33 周 |

每行包含此前所有优先级的工作量，不可重复相加。只读版一行只统计 M0、M1 工作量，双人周次沿用整套参考排程，包含其间并行开发对人员的占用。

- **团队与估算**　A 负责 Go、存储与任务执行，B 负责全栈交互、接入与联调。两人均可写 Go。每人每周按 4 个有效人日排，任务估算含设计、开发、自动化测试和交叉评审。单人按同一工作量串行。
- **读法**　W1 从正式启动周起算。分别用全部任务的低估值和高估值，按前置关系、固定负责人和每人同时一项排程。周次向上取整。任务明细展示高估情景，里程碑周次为两种情景的累计完成周。
- **边界**　先完成 P0，再排 P1 和 P2。阶段之间的优先级约束未在每项前置中重复。估算不含等待授权、等待外部账号、真实供应商联调、节假日及不可预见的接口变动。里程碑编号不指定发布版本。
- **更新节奏**　每次阶段验收记录实际人日、阻塞原因、未通过用例和回退演练结果。先按 T16 的实测结果重估各平台写入工作，再决定下一批方向。

| 里程碑 | 级别 | 任务 | 人日 | 双人预计验收周 | 可独立验收的成果 |
|---|---|---|---|---|---|
| M0 验证基线与发布准备 | P0 | 4 | 7–11 | 第 1–2 周 | 公布平台能力与验证等级，固定模拟数据和权限边界。 |
| M1 只读跨云对照 | P0 | 6 | 17–27 | 第 5–6 周 | 同一域名在两个账户中全量比对。导出差异，保存完整快照。 |
| M2 受控迁移与恢复 | P0 | 7 | 22–36 | 第 8–13 周 | 先复制缺失项，再单独开放受控更新、批量保护和反向计划。 |
| M3 证书上线核验 | P0 | 4 | 11–17 | 第 8–13 周 | 部署回执和线上证书分开呈现。支持仅重查、宽限期和通知。 |
| M4 快照与异常变更 | P0 | 5 | 14–23 | 第 11–16 周 | 按计划采集，区分云端配置差异与公开解析差异，支持告警和历史恢复预览。 |
| M5 分级授权与设备接入 | P1 | 9 | 30–50 | 第 16–25 周 | 子域委派、限权 DDNS、通行密钥、OIDC 和 LDAP 按独立入口启用。 |
| M6 拓扑与证书工作流 | P1 | 6 | 22–36 | 第 18–29 周 | 查看域名依赖，按版本运行可视化证书流程，支持条件分支和失败恢复。 |
| M7 资产与集群联动 | P2 | 5 | 17–28 | 第 21–33 周 | 管理注册商、成本和续费账单。按 Kubernetes Ingress 变化生成 DNS 计划。 |

### 首轮分工

- **第 1 周**　A 完成 T03，再开始 T04。B 处理 T01、T02。输出权限用例、模拟数据说明、验证矩阵草稿与待确认的许可事项。
- **第 2 周**　A 完成 T04 后推进 T11。B 完成 T02 后推进 T12。冻结记录样本、差异分类和只读 API 草案，形成首个可演示的模拟差异。
- **第 3–6 周**　先用固定响应开发 T15，T13 完成后接入 T14、T16。B 有余量时并行 T31。演示两组可新增、一组相同、一组冲突、一组不支持和一组目标独有的记录，全程不写云端。
- **首次写入前**　单独复核 T16、T21、T22、T23、T24，演练丢回执并验证开关。T25 和 T26 完成前不放开常规更新。若本轮只交付只读能力，可止于 T16。

### 范围追踪

| 需求 | 对应任务 | 用户能完成的操作 |
|---|---|---|
| 跨平台 DNS 迁移 | T11、T13、T14、T15、T22、T23、T24、T26、T27 | 从同名域的两个账户对照到按组复制，明确保留、跳过和冲突的记录。 |
| 全域差异与误操作保护 | T03、T12、T14、T16、T21、T25、T26 | 预览绑定执行版本，危险变更在服务端拦截。 |
| 证书部署后核验 | T31、T32、T33、T34 | 能找到仍提供旧证书的端点，并仅重查核验。 |
| 快照、异常变更与恢复 | T11、T41、T42、T43、T44、T45 | 可区分已知与待确认来源、对比两个版本并重新预览恢复。 |
| DNS 拓扑图 | T61、T62 | 查看域名、IP 和已登记服务器关系及影响范围。 |
| DDNS 设备接入 | T54、T55、T59 | 路由器与 NAS 可使用可撤销的单记录凭据。 |
| 子域名授权 | T51、T52、T53、T59 | 指定主机或子树的权限覆盖所有读写入口。 |
| Passkey、OIDC、LDAP | T56、T57、T58、T59 | 三种登录方式独立启用，保留本地管理员恢复。 |
| 可视化证书工作流 | T63、T64、T65、T66 | 可试跑、版本发布、执行条件分支与失败恢复。 |
| 域名资产和成本 | T71、T72 | 按注册商、期间和币种核对续费账单。 |
| Kubernetes 联动 | T73、T74、T75 | 从只读差异到有所有权约束的 Ingress 同步。 |
| 平台能力与验证矩阵 | T02、T04、T16 | 区分平台声明、自动化测试和真实联调。 |
| 许可与发布物 | T01 | 权利人确认授权，代码和发布物保留相应文本。 |

## 2. 初始决策与排除项

以下平台、阈值和保留天数均为首轮建议，不能视为当前版本已实施的限制。

- **首批平台**　仅在隔离模拟环境验证 Cloudflare 与 DNSPod 双向迁移。首版选择已登记、规范域名相同且远端标识不同的两个区域。两个本地账户若指向同一远端区域，拒绝生成写入计划。其余平台按操作白名单逐批扩展。
- **首批记录**　首先可写默认线路且无代理的普通 A、AAAA、CNAME 和 TXT。MX 与根域记录先只读，待 T25、T26 通过后按能力逐项开放。平台专用路由、转发、权重、暂停、混合优先级等无法无损表示时仅展示阻断原因。保留目标已有记录，禁止自动切换注册商 NS、删除源记录和修改 DNSSEC。
- **预览与保护**　建议计划 15 分钟过期。域内至少 10 个记录组时，更新或删除任一比例超过 30% 需额外确认。分母为目标完整快照中的组数。少于 10 组仍保护根域、MX、NS、DS 和验证 TXT。阈值是建议初值，在 T25 验证后配置化。
- **证书检查**　建议部署确认后立即查，未生效时在第 1、3、10、15 分钟重查，超过 15 分钟告警。按目标配置宽限期。托管 CDN 不强求与源站相同的叶证书，仍要验证主机名、有效期和信任链。
- **快照保留**　建议每 6 小时采集，默认保存最近 30 天的完整变化版本。相同内容复用密文引用，用户基线、活跃计划和未决结果不清理。接近备份容量预算时限制新采集并告警，禁止静默丢弃历史。
- **本期限制**　不做真实业务域名测试、自动接管他人记录、注册商支付、通用脚本执行或多集群全权限控制。持续双向镜像和自动切换权威 DNS 不计入工期。

### 实施顺序与停止点

1. **只读发布**　T03 和 T04 确认任务授权与测试基础，T11–T16 生成只读差异。T16 完成可停止开发并先收集使用反馈。
2. **新增试点**　T21 可在只读联调时开发。T22 和 T23 必须等 T16 验收。T24 验证成功后再为已登记的账户和记录类型开启新增。
3. **更新与恢复**　T25 保护危险批次。T26 同时依赖 T24 和 T25。恢复变更仍走审批与核对流程，T44 复用该实现。
4. **并行核验**　T31–T34 可独立开关。T41 和 T43 无需等待全部写入功能。T45 汇总 T27、T34、T44 的证据。
5. **后续迭代**　子域权限落地后再开放设备写入。拓扑和集群依赖同一套权限裁剪，证书流程依赖核验和部署去重。资产台账与集群模块分别开关。

## 3. 开发任务清单

每项包含可交付改动、最低验收条件和基线代码入口。A 与 B 表示建议主责，验收由另一人复核。周次为双人高估情景。代码入口是已有实现的参考位置，新文件按模块职责另建。

### M0 · 验证基线与发布准备（P0）

**交付**　公布平台能力与验证等级，固定模拟数据和权限边界。

**放行条件**　适配器与目录逐项匹配。许可结论明确前可并行开发，公开分发前确认授权与随包声明。

**停用与回退**　撤下错误声明，保留原测试和已确认的版权信息。

#### T01 确认许可和分发清单

主责 B · 1–2 人日 · W1 · 前置 无

- **交付**　核对 README 链接、上游 MIT 声明、实际沿用代码与第三方材料。向权利人提交待确认项，按确认结果补根目录文件和打包规则。
- **验收**　有书面授权依据再定本项目许可证。检查源码、六个平台压缩包及镜像随附声明。未确认时标记发布待定，不能擅自套用上游许可。
- **代码入口**　[`README.md`](../README.md)、[`.github/workflows/release.yml`](../.github/workflows/release.yml)、[`Dockerfile`](../Dockerfile)

#### T02 生成平台能力与证据表

主责 B · 2–3 人日 · W1–W2 · 前置 无

- **交付**　从 DNS 元数据、部署工厂和 MCP 工具注册表生成清单。按平台和操作标注声明、模拟测试、真实只读、真实写入的证据日期与版本。
- **验收**　基线 23 / 51 / 28 与实测目录不符时 CI 报差异。无证据显示未验证，不能把证书验证服务商算成解析适配器。
- **代码入口**　[`server/internal/providers/dns/metadata.json`](../server/internal/providers/dns/metadata.json)、[`server/internal/providers/deploy/catalog.go`](../server/internal/providers/deploy/catalog.go)、[`server/internal/httpapi/mcp_tools.go`](../server/internal/httpapi/mcp_tools.go)

#### T03 定义任务访问策略与契约

主责 A · 2–3 人日 · W1 · 前置 无

- **交付**　定义只读采集、跨域计划、应用和核验的权限表。约定稳定错误码、任务提交上下文和幂等键。先写禁止越权的失败测试。
- **验收**　源域只读加目标域读写可以申请迁移。反向授权、单域会话、过期令牌被拒。现有管理员任务权限不变。
- **代码入口**　[`server/internal/automation/runner.go`](../server/internal/automation/runner.go)、[`server/internal/httpapi/jobs.go`](../server/internal/httpapi/jobs.go)、[`server/internal/store/identity.go`](../server/internal/store/identity.go)、[`server/internal/contracts/document.go`](../server/internal/contracts/document.go)

#### T04 固定模拟服务与故障样本

主责 A · 2–3 人日 · W1–W2 · 前置 无

- **交付**　建立两账户同名域、Cloudflare 与 DNSPod 模拟端、DoH 和本地 TLS 站点。每次测试记录读取、写入、重试次数，支持超时、缺页和外部改值。
- **验收**　同一输入重复跑结果稳定。断网下可完成，零真实云调用。固定 0、1、99、100、101、1001 和 10001 条样本。
- **代码入口**　[`server/internal/providers/dns/provider_test.go`](../server/internal/providers/dns/provider_test.go)、[`server/internal/automation/worker_test.go`](../server/internal/automation/worker_test.go)、[`server/internal/httpapi/record_check.go`](../server/internal/httpapi/record_check.go)

### M1 · 只读跨云对照（P0）

**交付**　同一域名在两个账户中全量比对。导出差异，保存完整快照。

**放行条件**　两个方向都可复现，远端写调用为零。不完整采集不能产生可执行计划。

**停用与回退**　关闭采集和入口，清退排队扫描。已留存快照按访问权限只读。

#### T11 保存分片快照与完整性状态

主责 A · 3–5 人日 · W2–W3 · 前置 T03

- **交付**　三库新增快照头、密文分片和引用关系。按账户与域名隔离，记录来源、采集代次、页数、记录数和完成状态。接入密钥验证及备份清单。
- **验收**　空库、从结构 7 升级、同版本备份恢复通过。中断快照不可用，错误密钥拒绝读取，日志无记录明文。
- **代码入口**　[`server/migrations`](../server/migrations)、[`server/internal/store/master_key.go`](../server/internal/store/master_key.go)、[`server/internal/backup/backup.go`](../server/internal/backup/backup.go)、[`server/internal/backup/restore.go`](../server/internal/backup/restore.go)

#### T12 统一解析记录比较规则

主责 B · 3–5 人日 · W2–W3 · 前置 T02

- **交付**　按规范域名、类型、线路和路由标识分组，保留多值、优先级、TTL 和代理等语义。定义相同、新增、冲突、目标独有、不支持五类。
- **验收**　IDNA、根域、相对名称、尾点、无序多值和 TXT 空白用例通过。线路不可映射和域级 TTL 必须提示，不能静默降级。
- **代码入口**　[`server/internal/providers/dns/types.go`](../server/internal/providers/dns/types.go)、[`server/internal/httpapi/imports.go`](../server/internal/httpapi/imports.go)、[`server/internal/providers/dns/registry.go`](../server/internal/providers/dns/registry.go)、[`web/src/lib/records.ts`](../web/src/lib/records.ts)

#### T13 分页采集并拒绝残缺数据

主责 A · 3–5 人日 · W3–W4 · 前置 T04、T11、T12

- **交付**　以单独任务读取源和目标，复用 Provider 列表接口。检测重复游标、中间空页、总数变化、限流、采集新旧顺序。
- **验收**　1001 条跨页数据无重复遗漏。缺页和同数替换的模拟用例不能覆盖可信基线。晚到的旧任务不能替换新快照。
- **代码入口**　[`server/internal/httpapi/exports.go`](../server/internal/httpapi/exports.go)、[`server/internal/providers/dns/volc_jd.go`](../server/internal/providers/dns/volc_jd.go)、[`server/internal/automation/runner.go`](../server/internal/automation/runner.go)、[`server/internal/store/jobs.go`](../server/internal/store/jobs.go)

#### T14 生成不可变差异计划

主责 A · 3–4 人日 · W5 · 前置 T13

- **交付**　保存两份快照、目标账户、策略版本和逐组前后值。提供计划详情、分页和风险摘要。超时、权限变化或快照失效后禁止转执行。
- **验收**　同输入结果顺序一致，交换方向时新增和目标独有互换。只读接口调用写方法次数为零，未授权用户也无法读取摘要。
- **代码入口**　[`server/internal/httpapi/record_changes.go`](../server/internal/httpapi/record_changes.go)、[`server/internal/httpapi/jobs.go`](../server/internal/httpapi/jobs.go)、[`server/internal/store/master_key.go`](../server/internal/store/master_key.go)

#### T15 实现双账户对照界面

主责 B · 3–5 人日 · W3–W4 · 前置 T03、T12

- **交付**　在工具页选源和目标，展示采集进度、分组差异、冲突原因、建议处理方式及快照时间。提供脱敏摘要导出，暂不显示写入操作。
- **验收**　能筛选全部五类，键盘可展开详情，换账户后旧结果立即失效。导出不含密钥或敏感 TXT，单域会话没有跨域入口。
- **代码入口**　[`web/src/pages/tools.tsx`](../web/src/pages/tools.tsx)、[`web/src/components/change-by-name.tsx`](../web/src/components/change-by-name.tsx)、[`web/src/components/import-zones.tsx`](../web/src/components/import-zones.tsx)

#### T16 验收只读版本

主责 B · 2–3 人日 · W6 · 前置 T14、T15

- **交付**　前后端联调和三库回归。检查大区分页、来源标注、任务重启、撤权、日志访问与窄屏交互。保留可重复的差异基准样本。
- **验收**　正反向预览各跑两次，全部远端写调用为零。10001 条可分页浏览，整批越过上限不能提交。
- **代码入口**　[`web/src/pages/tools.tsx`](../web/src/pages/tools.tsx)、[`server/internal/httpapi/jobs.go`](../server/internal/httpapi/jobs.go)、[`deploy/checks/README.md`](../deploy/checks/README.md)

### M2 · 受控迁移与恢复（P0）

**交付**　先复制缺失项，再单独开放受控更新、批量保护和反向计划。

**放行条件**　通过新增与更新两次独立验收。版本冲突不写，未知结果不重发，回退前重新确认。

**停用与回退**　关写开关，停止领取和后续写入。逐项核对在途结果，按确认的反向计划处理。

#### T21 绑定执行授权和计划版本

主责 A · 3–5 人日 · W6–W7 · 前置 T14

- **交付**　冻结所选组、计划摘要、操作者、失效时间与版本。通过一次事务占用计划和创建任务，按固定顺序取得源及目标账户锁。
- **验收**　同一请求并发提交只入队一次。同键不同选择、过期、域名重绑、目标有新记录均不覆盖。任务启动及每组写入前复核权限和租约。
- **代码入口**　[`server/internal/httpapi/serialization.go`](../server/internal/httpapi/serialization.go)、[`server/internal/automation/locks.go`](../server/internal/automation/locks.go)、[`server/internal/store/jobs.go`](../server/internal/store/jobs.go)、[`server/internal/automation/runner.go`](../server/internal/automation/runner.go)

#### T22 复制目标缺失的记录组

主责 A · 4–6 人日 · W7–W8 · 前置 T16、T21

- **交付**　只允许选定方向和类型的新建。首批排除根域、关键记录和受保护的验证记录，沿用单批 10000 项上限。执行前取目标新快照并比较源、目标，逐组持久化意图、回执和写后观测结果。
- **验收**　源端写入始终为零。现有记录、系统记录和冲突组零写入。进程在发送后退出时重启先观察，无法确认则转待核对。
- **代码入口**　[`server/internal/automation/dns_mutation.go`](../server/internal/automation/dns_mutation.go)、[`server/internal/automation/runner.go`](../server/internal/automation/runner.go)、[`server/internal/providers/dns/reconcile.go`](../server/internal/providers/dns/reconcile.go)

#### T23 确认页与任务进度

主责 B · 3–5 人日 · W8–W9 · 前置 T16、T21

- **交付**　列出必跳过项、拟写入组、审批原因及影响范围，确认须附计划版本。接入任务中心、逐项结果、失败原因和取消。
- **验收**　双击只产生一个任务，取消只停止尚未发送的项。权限被撤时 SSE 和轮询均停止，不再暴露任一端的结果。
- **代码入口**　[`web/src/pages/tools.tsx`](../web/src/pages/tools.tsx)、[`web/src/pages/jobs.tsx`](../web/src/pages/jobs.tsx)、[`server/internal/httpapi/jobs.go`](../server/internal/httpapi/jobs.go)、[`server/internal/httpapi/job_recovery.go`](../server/internal/httpapi/job_recovery.go)

#### T24 核对、重试与新增试点

主责 A · 3–5 人日 · W10–W11 · 前置 T22、T23

- **交付**　按已成功、明确未写入、未知、部分成功分类。未知只能先核对。保护未解决明细不被清理，补故障注入和新增模式退出演练。
- **验收**　模拟丢回执、限流和租约转移。无重复创建、无盲重放。关闭新增开关后仅可查询和核对，已落地结果有来源凭证。
- **代码入口**　[`server/internal/httpapi/job_recovery.go`](../server/internal/httpapi/job_recovery.go)、[`server/internal/automation/retention.go`](../server/internal/automation/retention.go)、[`server/internal/store/job_cancellation.go`](../server/internal/store/job_cancellation.go)

#### T25 为高风险批次设置保护

主责 B · 3–5 人日 · W9–W10 · 前置 T16、T21

- **交付**　新增按域更新与删除比例、关键记录及绝对数量规则。聚合并发批次，避免拆单绕过。对网页、REST、MCP、旧批量入口统一在服务端执行，返回受影响的分组和原因。
- **验收**　边界 30% 与超过 30% 分开测试。单条关键 MX、超限删除和拆请求绕过场景有保护。未带有效确认的危险批次不能排队。
- **代码入口**　[`server/internal/httpapi/jobs.go`](../server/internal/httpapi/jobs.go)、[`server/internal/httpapi/mcp_actions.go`](../server/internal/httpapi/mcp_actions.go)、[`server/internal/httpapi/legacy.go`](../server/internal/httpapi/legacy.go)、[`web/src/components/search-batch.tsx`](../web/src/components/search-batch.tsx)

#### T26 开放显式更新和反向计划

主责 A · 4–6 人日 · W11–W12 · 前置 T24、T25

- **交付**　仅对支持条件写入或具备明确并发保护的记录组开放更新。以写前快照、回执、当前云端三方比对生成反向计划，只处理本次已确认的改动。
- **验收**　未发生后续编辑的组可恢复。发现他人改动、未知归属、部分成功或多值缺项时阻断自动覆盖。回退也要独立预览确认。
- **代码入口**　[`server/internal/automation/runner.go`](../server/internal/automation/runner.go)、[`server/internal/httpapi/job_recovery.go`](../server/internal/httpapi/job_recovery.go)、[`server/internal/providers/dns/types.go`](../server/internal/providers/dns/types.go)、[`server/internal/providers/dns/reconcile.go`](../server/internal/providers/dns/reconcile.go)

#### T27 完成写入与恢复演练

主责 B · 2–4 人日 · W12–W13 · 前置 T26

- **交付**　用隔离数据跑新增、更新、取消、补偿全流程。给任务详情加恢复预览入口和影响说明，发布写入白名单及退出步骤。
- **验收**　两个方向、三库、混合成功和旧批量客户端通过。演练中断后可以逐项对账。不能删除任意目标独有记录，不能自动切换 NS。
- **代码入口**　[`web/src/pages/jobs.tsx`](../web/src/pages/jobs.tsx)、[`web/src/pages/tools.tsx`](../web/src/pages/tools.tsx)、[`deploy/checks/README.md`](../deploy/checks/README.md)

### M3 · 证书上线核验（P0）

**交付**　部署回执和线上证书分开呈现。支持仅重查、宽限期和通知。

**放行条件**　旧证书、错误主机、链不完整、CDN 托管和多实例混用均给出正确结果，重复部署次数为零。

**停用与回退**　停用探测与告警，保留原部署回执。不得因核验关闭而改变续签。

#### T31 实现独立 TLS 观察器

主责 B · 3–5 人日 · W4–W5 · 前置 T03、T04

- **交付**　按指定域名、SNI、端口和可选目标地址建立 TLS 连接。验证主机、时间、链与叶证书指纹。托管 CDN 可显式选择仅域名和有效链模式。
- **验收**　模拟旧证书、缺中间链、过期、SNI 错位和多地址。拒绝未授权内网或本机目标，连接重查地址，超时释放连接。
- **代码入口**　[`server/internal/automation/probe.go`](../server/internal/automation/probe.go)、[`server/internal/transport/client.go`](../server/internal/transport/client.go)、[`server/internal/automation/certificates.go`](../server/internal/automation/certificates.go)

#### T32 分开记录部署与生效状态

主责 B · 3–5 人日 · W6–W7 · 前置 T31

- **交付**　在部署确认后派生只读核验任务，绑定部署尝试、目标版本和预期证书代次。设置传播宽限、退避和独立重查。
- **验收**　同一回执只创建一轮核验。过期任务不能覆盖新证书状态，未确认部署不会被探测结果改判，重查调用部署次数为零。
- **代码入口**　[`server/internal/automation/certificates.go`](../server/internal/automation/certificates.go)、[`server/internal/automation/deployment_intent.go`](../server/internal/automation/deployment_intent.go)、[`server/internal/store/jobs.go`](../server/internal/store/jobs.go)、[`server/internal/httpapi/deployment_resolution.go`](../server/internal/httpapi/deployment_resolution.go)

#### T33 展示逐目标核验与通知

主责 B · 3–4 人日 · W10–W11 · 前置 T32

- **交付**　部署页分别显示平台回执、端点、最近检查、期望与实际证书摘要。支持重查单个目标，超宽限期时通知，恢复时销警。
- **验收**　三台中一台旧证书可准确定位。CDN 宽松模式不显示指纹一致。失败、恢复通知各一次，不传递私钥。
- **代码入口**　[`web/src/pages/objects.tsx`](../web/src/pages/objects.tsx)、[`web/src/pages/jobs.tsx`](../web/src/pages/jobs.tsx)、[`server/internal/automation/notifications.go`](../server/internal/automation/notifications.go)、[`server/internal/store/outbox.go`](../server/internal/store/outbox.go)

#### T34 验收证书生效与旧任务兼容

主责 A · 2–3 人日 · W12–W13 · 前置 T33

- **交付**　验证人工核对、手工换证、同叶换链、目标改址及旧部署结果的兼容行为。新核验默认关闭，由管理员逐目标启用。
- **验收**　旧数据不触发历史重发。失败、超时、取消、停用和重复通知场景通过，核验关闭时原有续签与部署流程仍可运行。
- **代码入口**　[`server/internal/automation/deployment_retry_test.go`](../server/internal/automation/deployment_retry_test.go)、[`server/internal/httpapi/audit_deployment_test.go`](../server/internal/httpapi/audit_deployment_test.go)、[`server/internal/automation/certificate_expiry.go`](../server/internal/automation/certificate_expiry.go)

### M4 · 快照与异常变更（P0）

**交付**　按计划采集，区分云端配置差异与公开解析差异，支持告警和历史恢复预览。

**放行条件**　外部修改只发一次首报，恢复发一次。读失败不清空基线，只有再次确认才写回。

**停用与回退**　暂停周期采集和通知，保留最后完整基线、未结束事件及恢复引用。

#### T41 定期快照与容量控制

主责 A · 3–5 人日 · W8–W9 · 前置 T16

- **交付**　支持按域启用、手动采集、确认基线和版本保留。按账户限频、分散调度，失败只记录原因，保护计划、待核对事件及恢复引用。
- **验收**　两 Worker 同周期仅采一份。失败和空响应不能覆盖基线。清理后所有被引用版本仍可读，容量不足时显式告警。
- **代码入口**　[`server/internal/automation/runner.go`](../server/internal/automation/runner.go)、[`server/internal/automation/retention.go`](../server/internal/automation/retention.go)、[`server/internal/store/resources.go`](../server/internal/store/resources.go)、[`server/internal/backup/backup.go`](../server/internal/backup/backup.go)

#### T42 识别外部变化与公开解析差异

主责 A · 3–5 人日 · W13–W14 · 前置 T41

- **交付**　按记录组比较完整快照，关联已知写入与审计。将公开 DoH 结果单列，按 TTL、代理和线路区分暂未传播、预期差异及未知来源。
- **验收**　模拟外部改 MX、代理地址、地理线路和缓存旧值。不会把服务商 API 超时判为删除，不能凭时间相近断言操作者身份。
- **代码入口**　[`server/internal/httpapi/record_check.go`](../server/internal/httpapi/record_check.go)、[`server/internal/automation/optimization.go`](../server/internal/automation/optimization.go)、[`server/internal/store/master_key.go`](../server/internal/store/master_key.go)

#### T43 快照时间线和差异订阅

主责 B · 3–5 人日 · W11–W12 · 前置 T41

- **交付**　域名详情展示基线、时间线、两版对比、确认和忽略规则。通知按域和记录组聚合，可屏蔽短期维护窗口。
- **验收**　同一未恢复差异仅首报一次，恢复仅通知一次。忽略规则到期自动失效，敏感值不进入外部通知。
- **代码入口**　[`web/src/pages/domains.tsx`](../web/src/pages/domains.tsx)、[`web/src/pages/audit.tsx`](../web/src/pages/audit.tsx)、[`web/src/components/record-check.tsx`](../web/src/components/record-check.tsx)、[`server/internal/store/outbox.go`](../server/internal/store/outbox.go)

#### T44 从历史版本生成恢复预览

主责 B · 3–4 人日 · W14–W15 · 前置 T26、T42、T43

- **交付**　选择完整历史快照与现在比对，复用受控变更计划。区分仅查看、忽略、接受新基线和恢复四种动作，所有写入另行确认。
- **验收**　历史中存在而当前缺失的记录可预览补回，后加记录不自动删除。无写权限可看授权范围内的差异，不能恢复。
- **代码入口**　[`web/src/pages/tools.tsx`](../web/src/pages/tools.tsx)、[`web/src/pages/domains.tsx`](../web/src/pages/domains.tsx)、[`server/internal/httpapi/record_changes.go`](../server/internal/httpapi/record_changes.go)、[`server/internal/httpapi/job_recovery.go`](../server/internal/httpapi/job_recovery.go)

#### T45 完成 P0 隔离验收

主责 A · 2–4 人日 · W15–W16 · 前置 T27、T34、T44

- **交付**　用前一版本归档和密钥演练还原、升级、开关退回及跨模块故障。记录三库、容器、浏览器、性能和通知基线。
- **验收**　跨云任务、证书重查和定期扫描并行时无错误覆盖。未决状态可追溯，备份可读，每条高优先级用例有证据。
- **代码入口**　[`deploy/checks/single-container.py`](../deploy/checks/single-container.py)、[`.github/workflows/release.yml`](../.github/workflows/release.yml)、[`server/internal/backup/restore.go`](../server/internal/backup/restore.go)

### M5 · 分级授权与设备接入（P1）

**交付**　子域委派、限权 DDNS、通行密钥、OIDC 和 LDAP 按独立入口启用。

**放行条件**　受限凭据在网页、REST、旧 API、MCP 与任务执行时都不越权。外部身份源中断时本地管理员能登录。

**停用与回退**　分别关闭新登录和设备更新，撤销对应凭据，保留原有子域限制，禁止自动退回整域授权。

#### T51 定义子域与记录授权

主责 A · 4–6 人日 · W16–W18 · 前置 T03、T12

- **交付**　给逐域权限增加精确主机、子树、可操作记录类型和动作。按规范化域名标签匹配，现有整域授权显式保留，新增限制默认拒绝。
- **验收**　dev.example.test 可覆盖其下级，不能匹配 notdev.example.test。根域、通配符、国际化域名、移出授权范围的改名都单测。
- **代码入口**　[`server/internal/store/identity.go`](../server/internal/store/identity.go)、[`server/internal/httpapi/identity.go`](../server/internal/httpapi/identity.go)、[`server/internal/providers/dns/types.go`](../server/internal/providers/dns/types.go)

#### T52 各入口执行相同授权

主责 A · 4–7 人日 · W18–W19 · 前置 T51、T27、T44

- **交付**　API、搜索、导出、批量、旧接口、MCP 和 Worker 均按记录过滤。计划、快照与拓扑依赖整域时拒绝受限身份。补逐次撤权测试。
- **验收**　看不到隐藏记录的数量、任务日志、导出和聚合值。不能通过记录 ID 变更其他主机。历史全域权限样本行为不变。
- **代码入口**　[`server/internal/httpapi/api.go`](../server/internal/httpapi/api.go)、[`server/internal/httpapi/legacy.go`](../server/internal/httpapi/legacy.go)、[`server/internal/httpapi/mcp.go`](../server/internal/httpapi/mcp.go)、[`server/internal/httpapi/jobs.go`](../server/internal/httpapi/jobs.go)、[`server/internal/automation/runner.go`](../server/internal/automation/runner.go)

#### T53 交付授权管理界面

主责 B · 2–4 人日 · W18–W19 · 前置 T51

- **交付**　用户页增加子域选择、动作、类型、继承范围和生效权限预览。提交前列出将被替换的整域授权和冲突。
- **验收**　同名域跨账户隔离。取消、保存、撤销和刷新均正确，不会因空选择退回整域。只有授权管理员能修改。
- **代码入口**　[`web/src/pages/admin.tsx`](../web/src/pages/admin.tsx)、[`web/src/components/management.tsx`](../web/src/components/management.tsx)、[`server/internal/httpapi/identity.go`](../server/internal/httpapi/identity.go)

#### T54 发放单记录设备凭据

主责 A · 3–5 人日 · W20–W21 · 前置 T52

- **交付**　建立独立 DDNS 凭据，绑定平台、域名、A 或 AAAA 和具体记录。明文一次展示，存摘要，支持到期、轮换、撤销、限流和审计。
- **验收**　只允许修改指定记录值。删除后同名重建不自动继承。撤权、过期和轮换后旧凭据均失效，普通管理接口不接受设备凭据。
- **代码入口**　[`server/internal/store/identity.go`](../server/internal/store/identity.go)、[`server/internal/httpapi/identity.go`](../server/internal/httpapi/identity.go)、[`server/internal/store/resources.go`](../server/internal/store/resources.go)

#### T55 接入 DuckDNS 与设备配置

主责 B · 3–5 人日 · W21–W22 · 前置 T54

- **交付**　提供兼容路由和管理页，支持显式 IPv4、IPv6 及可信来源推断，保留其他解析属性。相同地址跳过，代理与应用日志均屏蔽令牌。
- **验收**　模拟路由器与 NAS 的请求和响应。连续相同请求仅首次产生写入。伪造转发头、越界域名、非法地址及多目标歧义被拒。
- **代码入口**　[`server/internal/httpapi/api.go`](../server/internal/httpapi/api.go)、[`server/internal/httpapi/legacy_external.go`](../server/internal/httpapi/legacy_external.go)、[`web/src/pages/admin.tsx`](../web/src/pages/admin.tsx)、[`server/internal/redaction/redaction.go`](../server/internal/redaction/redaction.go)

#### T56 接入 Passkey 登录与恢复

主责 B · 4–6 人日 · W16–W18 · 前置 T03

- **交付**　基于成熟 WebAuthn 库实现注册、登录、列出和撤销凭据，绑定站点来源。保留本地密码及 TOTP 恢复通道，操作需近期重新验证。
- **验收**　错误来源、过期或重复挑战被拒。多设备可独立撤销，最后一个可用管理员仍能通过已验证方式恢复。
- **代码入口**　[`server/internal/httpapi/identity.go`](../server/internal/httpapi/identity.go)、[`server/internal/httpapi/identity_extra.go`](../server/internal/httpapi/identity_extra.go)、[`web/src/pages/auth.tsx`](../web/src/pages/auth.tsx)、[`web/src/features/AuthPage.tsx`](../web/src/features/AuthPage.tsx)

#### T57 OIDC 登录与组映射

主责 A · 4–7 人日 · W21–W22 · 前置 T51

- **交付**　使用标准授权码流程和成熟客户端。按发行者与主体绑定用户，显式映射外部组，未知组默认无权，禁止按邮箱静默合并。
- **验收**　验证回调状态、错误受众、重复身份和移组撤权。本地应急管理员不依赖外部服务，登录故障可独立停用。
- **代码入口**　[`server/internal/httpapi/identity.go`](../server/internal/httpapi/identity.go)、[`server/internal/store/identity.go`](../server/internal/store/identity.go)、[`web/src/pages/auth.tsx`](../web/src/pages/auth.tsx)、[`web/src/components/settings-editor.tsx`](../web/src/components/settings-editor.tsx)

#### T58 LDAP 登录与身份回归

主责 A · 4–6 人日 · W23–W24 · 前置 T57、T52

- **交付**　通过加密连接查询目录，使用稳定对象标识，复用组到权限映射。设置目录超时、最小查询权限和离职撤权策略。
- **验收**　本地目录夹具覆盖禁用、重名、移组和超时。已有会话与令牌按撤权策略失效，外部组权限不能突破子域边界。
- **代码入口**　[`server/internal/httpapi/identity.go`](../server/internal/httpapi/identity.go)、[`server/internal/store/identity.go`](../server/internal/store/identity.go)、[`server/internal/config/config.go`](../server/internal/config/config.go)、[`web/src/pages/admin.tsx`](../web/src/pages/admin.tsx)

#### T59 验证身份组合和降级

主责 B · 2–4 人日 · W24–W25 · 前置 T53、T55、T56、T58

- **交付**　建立角色、认证源、会话类型、记录范围和写动作组合表。验证凭据泄露保护、旧入口兼容和停用流程。
- **验收**　每个入口均有允许及拒绝用例。撤销后排队任务不再写，降级期间无权限放大，敏感参数不进入导出、日志或告警。
- **代码入口**　[`server/internal/httpapi/identity.go`](../server/internal/httpapi/identity.go)、[`server/internal/httpapi/legacy.go`](../server/internal/httpapi/legacy.go)、[`server/internal/httpapi/mcp_test.go`](../server/internal/httpapi/mcp_test.go)、[`web/src/pages/admin.tsx`](../web/src/pages/admin.tsx)

### M6 · 拓扑与证书工作流（P1）

**交付**　查看域名依赖，按版本运行可视化证书流程，支持条件分支和失败恢复。

**放行条件**　跨租户图数据不泄露，循环流程无法发布。部分部署失败后不重复成功步骤。

**停用与回退**　关闭图入口，暂停新流程，等待或核对在途节点。切回旧调度前解除相同对象的占用。

#### T61 生成只读解析拓扑

主责 B · 3–5 人日 · W20–W21 · 前置 T16、T52

- **交付**　从已授权的最新完整快照生成域名、CNAME、IP 与已登记主机的关联。保留账户边界、采集时间和数据来源。
- **验收**　对环形别名、共享 IP、通配符和代理记录给出明确标记。不了解源站时不能推断真实主机，隐藏资源不影响可见节点计数。
- **代码入口**　[`server/internal/store/resources.go`](../server/internal/store/resources.go)、[`server/internal/httpapi/resources.go`](../server/internal/httpapi/resources.go)、[`server/internal/httpapi/record_check.go`](../server/internal/httpapi/record_check.go)

#### T62 拓扑浏览与影响分析

主责 B · 3–5 人日 · W22–W23 · 前置 T61

- **交付**　提供按账户、域名、IP 筛选，支持折叠、反向查询引用、受影响记录抽屉和等价列表。大图按需加载。
- **验收**　一千节点样本能分段浏览，键盘和窄屏可完成同一查询。撤权后刷新和导出均无残留，有权限才可跳转记录。
- **代码入口**　[`web/src/pages/domains.tsx`](../web/src/pages/domains.tsx)、[`web/src/features/DNSPages.tsx`](../web/src/features/DNSPages.tsx)、[`web/src/styles.css`](../web/src/styles.css)

#### T63 定义版本化证书流程

主责 A · 4–6 人日 · W24–W25 · 前置 T34

- **交付**　设计草稿、已发布、已停用三种配置状态。支持签发或续期、条件、部署、等待、核验和通知节点，绑定现有资源 ID 和版本。
- **验收**　环路、不可达节点、未授权目标和无效条件无法发布。已发布版本不可原地改写，定义和导出不含私钥、凭据或可执行脚本。
- **代码入口**　[`server/internal/httpapi/object_configuration.go`](../server/internal/httpapi/object_configuration.go)、[`server/internal/httpapi/validation.go`](../server/internal/httpapi/validation.go)、[`server/internal/store/resources.go`](../server/internal/store/resources.go)

#### T64 持久化节点执行与中断恢复

主责 A · 5–8 人日 · W26–W27 · 前置 T63

- **交付**　用父执行记录和现有子任务关联节点。通过检查点恢复，节点间传递引用。部署未知时暂停，禁止新旧调度同时接管一张证书。
- **验收**　中断后从已确认节点之后继续。重试失败分支不重发成功目标。取消、服务重启和配置更新均保留可追溯执行版本。
- **代码入口**　[`server/internal/automation/certificates.go`](../server/internal/automation/certificates.go)、[`server/internal/automation/worker.go`](../server/internal/automation/worker.go)、[`server/internal/store/jobs.go`](../server/internal/store/jobs.go)、[`server/internal/store/job_cancellation.go`](../server/internal/store/job_cancellation.go)

#### T65 交付可视化编排与试跑

主责 B · 4–7 人日 · W26–W27 · 前置 T63

- **交付**　提供流程画布、顺序列表、节点参数和模板。支持预览执行顺序、条件命中、发布差异及切换旧版本。
- **验收**　无鼠标可完成编辑。预览不创建付费订单、不提交证书和不发送通知。历史实例按旧版本回看。
- **代码入口**　[`web/src/pages/objects.tsx`](../web/src/pages/objects.tsx)、[`web/src/pages/jobs.tsx`](../web/src/pages/jobs.tsx)、[`web/src/components/provider-fields.tsx`](../web/src/components/provider-fields.tsx)

#### T66 验收异常分支和旧流程接管

主责 B · 3–5 人日 · W28–W29 · 前置 T64、T65

- **交付**　用证书临期、双目标部署、线上核验和失败通知组成端到端示例。支持按证书切换新旧调度，保留原对象 ID。
- **验收**　覆盖条件未命中、一个目标结果未知、恢复后继续和回退。每次到期周期同一对象最多一个有效调度源。
- **代码入口**　[`server/internal/automation/certificates.go`](../server/internal/automation/certificates.go)、[`server/internal/httpapi/deployment_resolution.go`](../server/internal/httpapi/deployment_resolution.go)、[`web/src/pages/jobs.tsx`](../web/src/pages/jobs.tsx)

### M7 · 资产与集群联动（P2）

**交付**　管理注册商、成本和续费账单。按 Kubernetes Ingress 变化生成 DNS 计划。

**放行条件**　账目分币种可复算，重复事件不重复创建，集群控制器不能接管人工记录。两项可分别发布。

**停用与回退**　冻结账单通知或停用集群同步，保留已有解析、所有权记录和历史账目。

#### T71 建立域名资产台账

主责 B · 3–5 人日 · W29–W30 · 前置 T52

- **交付**　按注册域名维护注册商、负责人、到期日、续费方式和账单币种。将多平台托管实例关联同一资产，支持手工纠正和保留来源。
- **验收**　同一注册域跨账户只计一次。子域和重复托管不能重复计费。具备 DNS 读权限不自动获得费用和联系人权限。
- **代码入口**　[`server/internal/httpapi/domaininfo.go`](../server/internal/httpapi/domaininfo.go)、[`server/internal/domaininfo/lookup.go`](../server/internal/domaininfo/lookup.go)、[`web/src/components/domain-dates.tsx`](../web/src/components/domain-dates.tsx)

#### T72 续费账单与成本报表

主责 B · 3–5 人日 · W30–W31 · 前置 T71

- **交付**　按期间登记应付、实付、退款及提醒，使用最小货币单位或精确小数，提供按月、注册商、币种筛选与导出。
- **验收**　跨年、闰日、部分退款和重复导入通过。不同币种不直接求和。无支付或自动扣款，导出权限和提醒去重可验证。
- **代码入口**　[`web/src/pages/dashboard.tsx`](../web/src/pages/dashboard.tsx)、[`web/src/pages/domains.tsx`](../web/src/pages/domains.tsx)、[`server/internal/automation/expiry.go`](../server/internal/automation/expiry.go)、[`server/internal/httpapi/exports.go`](../server/internal/httpapi/exports.go)

#### T73 只读接入 Kubernetes 资源

主责 A · 4–6 人日 · W29–W30 · 前置 T14、T52

- **交付**　以独立只读身份观察指定命名空间的 Ingress 和关联 Service。按域后缀白名单产生期望 A、AAAA 或 CNAME，先只展示差异。
- **验收**　模拟集群 API 的首次同步、重复事件、断连重列和负载均衡地址缺失。无资源写权限，断连不得生成删除候选。
- **代码入口**　[`server/internal/providers/deploy/k8s.go`](../server/internal/providers/deploy/k8s.go)、[`server/internal/automation/runner.go`](../server/internal/automation/runner.go)、[`server/internal/httpapi/record_changes.go`](../server/internal/httpapi/record_changes.go)

#### T74 受控同步与所有权冲突

主责 A · 4–7 人日 · W30–W32 · 前置 T73、T27

- **交付**　在记录组上绑定集群、命名空间、资源 UID、策略和最后确认值。显式启用后仅新增或更新自有记录，人工记录和其他控制器写入进入冲突队列。
- **验收**　同域不同集群、UID 更换、TXT 所有权冲突、人工改值和资源删除均不误写。默认只预览，源删除只生成待审建议。
- **代码入口**　[`server/internal/httpapi/cloudflare_tunnel.go`](../server/internal/httpapi/cloudflare_tunnel.go)、[`server/internal/automation/locks.go`](../server/internal/automation/locks.go)、[`server/internal/providers/dns/reconcile.go`](../server/internal/providers/dns/reconcile.go)

#### T75 集群策略页与停用演练

主责 B · 3–5 人日 · W32–W33 · 前置 T74

- **交付**　提供策略范围、冲突清单、最近同步、暂停和重新扫描入口，标识外部控制器管理的同名记录，说明权限和卸载行为。
- **验收**　断网、删除命名空间和停用后无误删。定期全量对照能恢复断连期间的新建事件。队列中的旧策略不可继续写。
- **代码入口**　[`web/src/pages/objects.tsx`](../web/src/pages/objects.tsx)、[`web/src/pages/jobs.tsx`](../web/src/pages/jobs.tsx)、[`server/internal/httpapi/object_configuration.go`](../server/internal/httpapi/object_configuration.go)

## 4. 实现约束与接口草案

### 现有机制与拟新增的行为

- **采集与比较**　复用 Provider.ListRecords、导入校验与导出分页。取全量后以规范化 FQDN、类型、线路、路由策略标识形成记录组。按类型规范化值，保留 TXT 空格、MX 优先级与多值基数。TTL 的自动值、区域共享值、单记录值分开建模，服务商 ID 只在本端定位。
- **完整性**　比较采集起止版本。无区域版本的供应商，写入前二次读取核对完整集合。分页重复、截断、检测到集合变化或适配器无法判定完整性时标为不可信。无原子快照的云端仍有并发窗口，写后重读，冲突时停止余项并报告。
- **变更计划**　建议新建 zone_snapshots、zone_snapshot_chunks、dns_change_plans 与 dns_change_items。计划保存源和目标的快照引用、账户绑定、能力版本、筛选范围、操作者、有效期和选中组摘要。每次改选新增修订，已确认版本不可变，过期需重算。
- **任务授权**　目前 Runner.check 对 record_batch 以外的任务默认要求管理员，canJob 对普通令牌也有限制。新增显式任务策略，覆盖提交、领取、每次写、查询、SSE 和重试，拒绝未登记类型。沿用 JobSubmission 持有原始授权范围，再取当前权限的交集。只读需源和目标可读，应用另需目标可写。
- **锁与写入**　沿用 dns-account 锁，去重后按固定顺序申请，避免和普通修改、批处理、调度、签发冲突。请求入队不跨网络持有数据库事务。保存操作意图后再调用平台，写前核对租约、取消状态、策略版本和当前组版本，写后通过回执与重读确认。新增任务同时接入 Worker 注册、锁、取消、重试、核对与保留策略。
- **未决结果**　成功项跳过，明确未提交项可重试。发送后丢回执的项标为 unknown，混合结果保留 partial。待核对任务及其快照、明细不可被普通历史清理删除。现有 retention.go 对部分非部署任务会清理，需显式保护新类型。取消只停止后续操作。
- **证书与通知**　用独立的 certificate_checks 保存目标版本、证书代次、期望策略和每个端点的检查结果。区分等待传播、通过、证书不符、不可达、已过时。调度器按到期时间领取检查，不用常驻等待占用 Worker。复用业务事件与 outbox，按目标、代次、状态去重。
- **存储及兼容**　基线 goose 结构版本 7。三套迁移目录按合并顺序追加，禁止修改已应用文件。每张新表同步 ApplicationTables、备份定义、恢复顺序、外键与密文校验。密文绑定表和主键，设备令牌只存摘要，快照与差异中的敏感字段不得出现在日志、通知或明文导出。
- **容量与性能**　当前归档上限为 1 GiB，序列化明文还有 3/4 上限。用实际压测样本估算日增量、保留成本与备份峰值。建议在 2 核、4 GiB 隔离实例，以 1 万条记录、每端 100 条每页、模拟响应 20 ms 连跑 20 次，记录中位数、P95、峰值内存及 API 调用数。初始目标为异步入队 P95 低于 1 秒、只读对照 P95 低于 60 秒、单次增量内存低于 256 MiB，超限先分析再开放更大范围。

### HTTP 接口

下表为设计草案。除设备兼容路由外，统一以前缀 `/api/v1` 暴露。复用现有认证、CSRF、审计和错误返回。读取当前无权访问的对象时，错误响应不泄露其他账户信息。

| 阶段 | 拟新增或扩展的操作 | 语义 |
|---|---|---|
| M1 | `POST /dns-plans` | 传源域、目标域与模式。异步只读采集，返回 202 和任务、计划 ID。 |
| M1 | `GET /dns-plans/{id}` | 分页读取差异、状态、完整度、风险、版本和过期时间。逐次验证两端权限。 |
| M2 | `POST /dns-plans/{id}/apply` | 携带修订、选定组、确认依据和幂等键。版本或范围变化返回 409，不可表达或缺少确认返回 422。 |
| M2 | `POST /dns-plans/{id}/reverse` | 按前后值与当前状态创建新的只读反向计划。仅可撤回有可靠归属的本次操作。 |
| M2 | `POST /jobs/{id}/reconcile 或 /retry` | 扩展现有核对和重试逻辑，单独处理未决项目。沿用任务日志、取消、事件流。 |
| M3 | `GET /deployments/{id}/checks` | 按目标和证书代次读取平台回执、握手观察值及宽限状态。 |
| M3 | `POST /deployments/{id}/checks` | 仅发起重查，目标必须来自已授权配置，拒绝临时指定任意网络地址。 |
| M4 | `GET /domains/{id}/snapshots` | 读取快照时间线和差异。历史恢复通过新建 dns-plans 的恢复模式完成。 |
| M4 | `POST /domains/{id}/baselines` | 绑定当前完整快照及版本，确认新基线。不得触发 DNS 写入。 |
| M5 | `POST /domains/{id}/ddns-tokens` | 管理端生成设备凭据。客户端兼容路由另设 /ddns/update，与一般 API 令牌隔离。 |
| M6 | `GET /topology 与 POST /certificate-workflows` | 图按权限裁剪，流程定义先保存草稿。发布和执行针对确定版本另设动作。 |
| M7 | `GET /assets 与 POST /cluster-sync-policies` | 资产费用另行鉴权。集群策略只读启动并复用现有计划执行入口。 |

首版不扩充 MCP 写工具。新页面走正式 REST 契约并生成前端类型，已有 28 个 MCP 工具和旧 API 继续执行统一授权、敏感字段过滤与危险批次检查。需要显式确认但旧客户端无法表达时，拒绝本次危险操作并引导至受支持的确认流程。

### 数据生命周期

| 对象 | 状态与索引依据 | 删除或保留规则 |
|---|---|---|
| 快照 | 采集中 → 完整或不完整，按域、代次和采集时间检索 | 保留基线、未决计划和争议记录。删除前核对引用及并发恢复。 |
| 差异计划 | 草稿 → 已就绪 → 已占用或已失效，计划修订与幂等键唯一关联 | 应用后只读。变更选择创建新修订，过期不能重用。 |
| 逐项操作 | 待执行 → 已记意图 → 已成功、明确失败或结果未知 | 保留操作前值、回执及已确认后值。结果未知时冻结相同范围的重复提交。 |
| 变更事件 | 首次发现 → 已通知 → 已确认或已恢复，按域和差异代次去重 | 忽略仅压制告警。接受基线、恢复 DNS、清理视图是三项独立审计操作。 |
| 验证结果 | 部署代次 + 目标 + 端点，区分未生效、通过、不可达和失效 | 新代次替换展示指针，旧证据只读。核验任务没有部署权限。 |
| 身份与集群 | 外部主体、凭据、资源 UID、配置版本和归属独立持久化 | 撤销保留必要审计，删除连接不删除服务商记录。外部身份禁用不扩大本地权限。 |

## 5. 验收、上线与回退

### 首版固定验收样本

在隔离夹具中模拟 Cloudflare 迁往 DNSPod，域名为 example.test。双方使用可映射的默认线路和相同 TTL。下表仅列 6 个业务记录组，系统 SOA、NS 不参加计数。

| 主机和类型 | 模拟源 | 模拟目标 | 预期分类 | 处理方式 |
|---|---|---|---|---|
| www · A | 192.0.2.10 | 192.0.2.10 | 相同 | 跳过，回执不含写操作。 |
| api · AAAA | 2001:db8::10 | 不存在 | 新增 | 进入可选清单。 |
| static · CNAME | www.example.test. | 不存在 | 新增 | 规范化尾点后进入可选清单。 |
| mail · A | 192.0.2.20 | 192.0.2.21 | 冲突 | 保留目标值，禁止在新增批次覆盖。 |
| edge · A | 192.0.2.30，已代理 | 不支持代理 | 不支持 | 说明代理丢失风险，不自动降为普通 A。 |
| legacy · TXT | 不存在 | keep | 目标独有 | 保留，不生成删除操作。 |

T16 只读对照应有 6 组，远端写入 0 次。T24 的隔离试点勾选两个新增组，首轮新建 2 次、更新与删除 0 次。再次采集后相同 3 组，新增 0 组，其余三类各 1 组。再跑一次新增应写入 0 次。反向测试使用独立夹具，单独验证平台特性。

### 跨模块回归用例

| 用例 | 任务 | 测试输入 | 必须观察到的结果 |
|---|---|---|---|
| A01 | T13、T16 | 源有 1001 条，中间某页为空，最后一页仍有结果。 | 快照显示不完整，旧基线不变，无任何写入入口。 |
| A02 | T12、T15 | 来源含代理、停用、同名多值、混合 MX、带首尾空格的 TXT。 | 按组预览，不能保留的属性逐项标出。既不自动启用，也不抛弃值。 |
| A03 | T21、T25 | 10 组里改 3 组、改 4 组、删除唯一 MX。 | 等于阈值与超过阈值分开处理。关键记录独立保护，迁移禁止项始终不能放行。 |
| A04 | T21、T24 | 两人提交同一计划，执行前有人通过控制台改目标。 | 重复请求只有一份任务。旧计划被拒，显示需重新采集，现有改动不丢失。 |
| A05 | T22、T24 | 服务商已接收写入，本地保存回执前进程退出。 | 重启先核对，未确认项不重发。核对证据仍在，确认成功后不再写。 |
| A06 | T23、T52 | 任务运行中撤销令牌或子域授权。 | 停止后续写，日志与订阅收回访问，已确认的操作保持可审计。 |
| A07 | T26、T44 | 迁移后有人修改两组中的一组，再尝试恢复。 | 未动的一组可选，另一组标为冲突。恢复自动生成预览，无隐式删除。 |
| A08 | T32、T34 | 两台已换证、一台仍旧，随后发起新部署。 | 宽限期内等待，超时只通知一次，旧任务不得覆盖新一代结果。 |
| A09 | T42、T43 | 云侧 MX 被外改，同时公共递归查询仍返回旧值。 | 分别显示云端变化和传播状态，外部变更告警去重，恢复后仅销警一次。 |
| A10 | T11、T45 | 旧归档、错误密钥、仅密钥标记的空目标、新版快照归档。 | 旧归档用原版本恢复再升级。错误密钥停止。新归档在相同结构上预演不留业务行，正式恢复后可读。 |
| A11 | T55、T59 | 设备尝试修改其他主机、用户移组、外部登录源离线。 | 所有越界写入均拒绝。设备令牌在日志中不可见，本地管理员仍可进入。 |
| A12 | T62、T66 | 共享 IP 上存在隐藏域，流程在部分部署后中断。 | 拓扑不暴露隐藏节点和数量，流程仅恢复可确认的未完成分支。 |
| A13 | T72、T75 | 同一域多币种账单、集群事件重复或断连重列。 | 按币种复算无重复，人工 DNS 不被覆盖，断连与删除事件均不自动删记录。 |

### 风险与应对

| 观察到的情况 | 主责与任务 | 处理方式 |
|---|---|---|
| 服务商读不全或不支持并发保护 | A · T13、T26 | 保留只读对照和受支持的新增操作。禁用不可靠的更新类型，补齐能力矩阵后再开放。 |
| 域权限变更或 API 使用旧凭据 | A · T03、T52 | 服务端取权限交集。缺少任务身份、过期或变更超出授权范围时停止，禁止隐式提升为管理员。 |
| 有回执遗漏或重复写入迹象 | A · T24、T45 | 暂停该平台方向，冻结未决项，保留写前快照。逐项确认后恢复，避免再次发出同一变更。 |
| 监测造成误报或采集量过大 | B · T33、T43 | 分开展示服务商状态与外部观察值。按账户减少并发和采集频率，保留最后完整基线。 |
| 快照推高备份容量 | A · T11、T41 | 在达到归档限制前预警和暂停新采集。复核历史引用及备份恢复结果后再恢复采集。 |
| 工期不足以完成全部 P0 | A、B · T16、T24 | 先交付只读对照，再考虑仅新增和独立证书核验。顺延更新及历史恢复，保留授权、核对与恢复测试。 |

### 完成条件与发布步骤

- **各任务完成**　先提交能复现目标行为的测试，完成实现、错误路径、权限、脱敏和回退说明，再交叉评审。每个任务的验收列是最小场景，未通过不能勾选完成。文档与许可任务以链接、归属和打包清单校验。
- **契约与前端**　新增接口在 server/internal/contracts 维护。改动前先有有效的嵌入资源，运行 go run ./cmd/contracts --write 后重新构建前端，再用 --check 校验。使用 Node 26，web/ 依次执行 npm ci、npm run lint、npm test、npm run build。所有 Go 校验前确保 web 构建已完成。
- **后端与数据库**　使用 Go 1.26.6+，在 server/ 执行 go vet ./...、go test -race -p 1 ./...、go run ./cmd/contracts --check。按发布工作流在隔离 SQLite、MySQL 8.4、PostgreSQL 18 分别覆盖存储、HTTP API、Worker、备份、CLI。连接仅用权限 0600 的隔离 _DSN_FILE，串行执行。
- **端到端**　使用保留测试域名和模拟 DNS、CA、TLS、通知、身份源及 Kubernetes API。验证桌面、窄屏、深浅主题、键盘、深层路由刷新、断线重连与控制台。按 deploy/checks/README.md 执行单容器验收，另测拆分 API / Worker。运行 git diff --check，记录版本、样本与结果。
- **分批启用**　所有新写入和周期任务默认关闭。先隔离验证，再仅对明确启用的账户、域名、目标和操作开放。建议试点观察 24 小时且覆盖至少两个完整周期，期间不操作真实域名做测试。观察计划冲突率、未决项年龄、重复写入、队列积压、备份大小与错报告警。
- **停止条件**　出现越权、密钥泄露、重复外部写入、无意删除或备份不可恢复，立即关掉对应能力并停止扩大范围。超时、未知回执和任务积压先暂停新写入，逐项核对后才恢复。已发生的外部修改只能经重新确认的补偿计划处理。
- **升级与退出**　变更结构前先停写并保存数据库、匹配版本的应用归档、主密钥和配置。优先关闭功能。旧程序未验证兼容新库时，不得直接切回旧镜像指向新库。用原版本、原引擎和相同主密钥在隔离空目标先预演恢复，再正式恢复并验证。切换前先核对备份时间点以后的业务差异，避免丢失新增数据。

### 首次交付评审材料

- [x] [平台方向、类型白名单和限制](dns-plans.md) 与 [平台能力表](platform-matrix.md)。
- [x] [双向模拟账户样本和写入计数](zoneplan.md)。
- [x] [接口契约](../server/openapi.json)、[关键截图、权限回归与三库验证记录](acceptance.md)。
- [x] [入队、内存和归档测量](acceptance.md)、[容量预测](zoneplan.md)、[停用与旧版恢复演练](../deploy/checks/README.md)。
- [x] [许可未决事项](distribution.md) 和 [下一阶段试点建议](acceptance.md)。本项只核对评审材料，授权和试点仍待完成。

## 6. 依据与维护

基线资料包括 [`README.md`](../README.md)、[`UPSTREAM_COMMIT`](../UPSTREAM_COMMIT)、[`docs/full-feature-comparison.md`](../docs/full-feature-comparison.md)、[`docs/upstream-parity.md`](../docs/upstream-parity.md)、[`.github/workflows/release.yml`](../.github/workflows/release.yml)。上游基准保持不变。

设计参考来自公开项目的功能说明和实现，采用独立实现。以下为调研时的固定提交。

[彩虹 DNS 基准](https://github.com/netcccyun/dnsmgr/tree/24c9e1af7c0950a8d225666fcae5c0748397882a) · [KSM-DNS 迁移](https://github.com/KSM-Team/KSM-DNS/tree/042556240ea4c5248c577cb40a540bccb272030f) · [Aster DNS 测试矩阵](https://github.com/starhui-dev/aster-dns/blob/3a465b7f24918c431601ffe677177c8c71832552/docs/TEST_MATRIX.md) · [DNSControl 预览](https://github.com/DNSControl/dnscontrol/blob/4ae6a72add535b308eb439e7c879bea09c3cb587/documentation/commands/preview-push.md) · [octoDNS 保护阈值](https://github.com/octodns/octodns/blob/7a4c9afc9e5c01e7991349b2b4dcace5593e4479/octodns/provider/plan.py) · [Certimate 核验](https://github.com/certimate-go/certimate/blob/b8890032e91bcc69a0bcb62d097d9e3fe43f9e52/internal/workflow/engine/executor_bizmonitor.go) · [Domain Locker 变化监测](https://github.com/lissy93/domain-locker/tree/c8e168e7588449d5ebc51f0c38421a08510be20f) · [DomainSprite 授权](https://github.com/zouXH-god/DomainSprite/blob/daa353929ece38f1f349c73dcc7b9c04b2fcd957/views/permissions.go) · [ExternalDNS 所有权](https://github.com/kubernetes-sigs/external-dns/blob/99ae4bfb989e758cd4c22feafbe3b14a5dac1900/docs/registry/txt.md)

沿用任务 ID 更新计划。认领、状态、实际耗时和验收记录可在任务表中维护。后续变更范围或依赖时，同步重估受影响的里程碑及资源占用。

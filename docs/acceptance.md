# M0–M7 隔离验收与回退

2026-12-25，在 v2.3.3（`8dffbb5`）基础上的开发工作区验证。版本文件和上游基准保持原值。对应 [开发计划](development-plan.md) 的 A01–A13。所有数据都是本地夹具，使用保留测试域、临时数据库、回环服务和虚拟认证器。未访问生产实例或真实服务商，未发布。

## 验证环境

| 检查 | 结果与边界 |
|---|---|
| Go 1.26.10 | 先构建嵌入资源，再生成和核对 [OpenAPI](../server/openapi.json) 与 [TypeScript](../web/src/generated/contracts.ts)。`go vet ./...`、`go mod tidy -diff`、构建及 SQLite 全量 `go test -race -p 1 ./... -count=1` 通过。 |
| 数据库 | SQLite 全量回归中 20 个包通过，5 个包没有测试。独立的 MySQL 8.4 和 PostgreSQL 18 各按 Worker、HTTP API、存储、备份、CLI 串行运行五组竞态测试，全部通过。清除继承的 DSN，只传入权限为 0600 的测试连接文件。 |
| Node 26.12.1 | 复用已安装的依赖。ESLint、25 个文件的 122 个 Vitest 用例、TypeScript 与 Vite 构建通过。账单测试中 XLSX 库会提示未加载代码页表，已测 UTF-8 中文和 XLSX，未验证其他旧编码。 |
| 平台依据 | [平台矩阵](platform-matrix.md) 声明 23 个 DNS 适配器、51 个部署适配器和 28 个 MCP 工具。32 个被引用的离线测试通过。未覆盖的操作仍标为未验证。 |
| 打包 | 10 个发布脚本用例通过，校验了 111 份去重声明。源码及镜像保留 [NOTICE](../NOTICE) 和 [第三方声明](../THIRD-PARTY-LICENSES.md)。[分发许可事项](distribution.md) 仍需权利人确认。 |
| 容器 | 以本地缓存的运行镜像层、当前静态 Linux 二进制及两份声明离线组装。单容器和拆分 API、Worker 均验证迁移、非 root、排队与通知、SIGTERM、重启、密钥与业务行持久化。未从外部拉取镜像或重新构建依赖层。 |

旧版恢复演练使用 `8dffbb5` 的命令行程序和本次 Linux amd64 归档解包出的程序。按[隔离验收步骤](../deploy/checks/README.md)分别以 `--engine sqlite`、`--engine mysql` 和 `--engine postgres` 运行[恢复脚本](../deploy/checks/upgrade-archive.py)。三个引擎均拒绝错误密钥，从结构 7 恢复后升到 19，再制作和恢复新版归档。两次预演后用户与对象数均为零，正式恢复后各为一条，升级保留原主密钥，原用户可登录并读取原通知渠道。SQLite 另查外键和完整性。

## 离线归档

使用 `CGO_ENABLED=0` 交叉编译并运行[打包脚本](../.github/scripts/package.sh)。六份归档均核对了文件清单、二进制格式、Go 目标系统和架构。每包七个文件，程序与构建输出逐字节一致，版本、README、上游基准、配置示例和两份声明与源码一致。表中大小仅对应这次工作区验收，未发布。

| 归档 | 字节 | 程序格式 | 运行验证 |
|---|---:|---|---|
| `dnsmgr_2.3.3_linux_amd64.tar.gz` | 13,276,199 | ELF x86-64 | 版本命令、三库恢复、单容器和拆分部署通过 |
| `dnsmgr_2.3.3_linux_arm64.tar.gz` | 12,192,179 | ELF AArch64 | 未运行 |
| `dnsmgr_2.3.3_darwin_amd64.tar.gz` | 13,400,145 | Mach-O x86-64 | 未运行 |
| `dnsmgr_2.3.3_darwin_arm64.tar.gz` | 12,576,353 | Mach-O arm64 | 未运行 |
| `dnsmgr_2.3.3_windows_amd64.zip` | 13,415,256 | PE32+ x86-64 | 未运行 |
| `dnsmgr_2.3.3_windows_arm64.zip` | 12,182,314 | PE32+ ARM64 | 未运行 |

## 固定样本与性能

Cloudflare 与 DNSPod 两个模拟账户使用 `example.test`。[夹具](../server/internal/zoneplan/dnsfixture/provider.go) 每个方向重复对照两次，计数顺序同界面。

| 方向 | 相同 | 新增 | 冲突 | 目标独有 | 不支持 | 模拟写入 |
|---|---:|---:|---:|---:|---:|---:|
| Cloudflare → DNSPod | 1 | 2 | 1 | 1 | 1 | 0 |
| DNSPod → Cloudflare | 1 | 1 | 1 | 3 | 0 | 0 |

两个方向另用独立夹具执行写入。`TestDNSPlanWorkerPair` 在 DNSPod 新增两条，再对照时三组相同、新增为零。`TestDNSPlanWorkerDNSPodToCloudflare` 在 Cloudflare 新增一条 TXT，重复对照无新增，再通过反向预览只删除这一组，核对全域恢复原状。两个方向均验证重复提交沿用原任务、来源零写入。人工改过的组保留冲突。

| 测量 | 中位数 | P95 | 说明 |
|---|---:|---:|---|
| HTTP 预览入队 | 8.33 ms | 14.20 ms | `TestDNSPlanRESTLargePreview`，临时 SQLite 上用进程内 HTTP 处理器发起 20 次请求，未访问 DNS。只计请求入队，不含网络和 Worker 等待。 |
| 双端采集、保存和对照 | 10.090 s | 10.294 s | `TestZonePlanLoadProfile`，每端 10,000 条，每页 100 条、延迟 20 ms，双读，20 轮合计读取 8,000 次，无写入或重试。 |

第二项按 10 ms 间隔采样，Go 堆增量峰值 19,560,280 字节。同一内容重复采集时密文载荷保持 271,732 字节。两端各改一条后增至 543,476 字节，加密整库归档为 824,739 字节。共享主机使用 `GOMAXPROCS=2`、`GOMEMLIMIT=4GiB` 及竞态检测，未隔离物理 CPU，未测进程 RSS。保留成本和重跑命令见[快照测量](zoneplan.md)。

## 跨模块证据

测试名可在 [Worker](../server/internal/automation/)、[HTTP API](../server/internal/httpapi/)、[快照](../server/internal/zoneplan/)、[存储](../server/internal/store/)、[集群](../server/internal/cluster/) 及 [备份](../server/internal/backup/) 目录定位。一个场景分成多个用例时，各用例使用独立数据。

| 编号 | 主要证据 | 观察结果 |
|---|---|---|
| A01 | `TestDNSPlanWorkerIncomplete`、`TestZonePlanRejectsIncompleteScans` | 1,001 条中途缺页时拒绝预览，最后完整基线不变。 |
| A02 | `TestZonePlanCanonicalOwnerAndValues`、`TestZonePlanGroupsAndMXPreferences`、`TestZonePlanUnsupportedAttributes` | 保留 TXT 空格、多值和 MX 优先级。代理、停用及线路等不能无损处理的属性标出原因。 |
| A03 | `TestBatchRiskBoundaryAndGroupIdentity`、`TestBatchRiskCriticalMXBindingsAndIdempotency`、`TestBatchRiskSplitAcrossIdentitiesAndEntrypoints` | 区别 3/10 与 4/10，关键 MX 另行确认，多入口按目标累计。 |
| A04 | `TestDNSPlanWorkerRejectsDrift`、`TestDNSPlanRESTLifecycle` | 两个提交者只建一份任务。目标外改后阻止旧计划。故意让保存明细失败后，任务、计数和确认审计一起回滚，原确认可以重试。 |
| A05 | `TestDNSPlanWorkerInterruptedAfterCreate`、`TestDNSPlanRecoveryAPI` | 模拟服务商接受创建后取消首个 Worker 上下文，未强杀进程。租约接管先读目标，无回执时不认领。冲突保持未知并阻止后续写入。另测 429 和丢回执。 |
| A06 | `TestDNSPlanWorkerRevocation`、`TestRecordGrantRunningWorkerAndStreamRevocation` | 授权撤销后阻止后续写入，任务、日志和事件流重新鉴权。已确认的写入可追溯。 |
| A07 | `TestDNSPlanWorkerReverseUnchangedOnly`、`TestDNSPlanWorkerRestoreAndReverseUpdate` | 预览只允许恢复有归属且未被外改的记录，目标独有项不隐式删除。 |
| A08 | `TestCertificateCheckMixedGraceTimingAndNewReceipt`、`TestCertificateCheckDeduplicatesFailureAndRecovery` | 定位三台中仍使用旧证书的一台，新回执替换旧检查，宽限期、超时及恢复通知分别验证。 |
| A09 | `TestHistoryDoHStoredSeparatelyAndStaleLease`、`TestHistoryNotificationLifecycleAndRetention` | 云侧 MX 变化与递归观察分开保存，失败、去重及恢复通知独立验证。 |
| A10 | `TestZonePlanUpgradeAndArchive`、`TestRestoreMasterKeyBinding`、`TestBackupRestoreAllTablesEncryptionAndFK`、[原版恢复脚本](../deploy/checks/upgrade-archive.py) | 结构 7 的旧程序先恢复旧归档，再升级至 19。错误密钥拒绝，预演无业务行。新版分片、共享载荷及引用恢复后可读取。 |
| A11 | `TestDDNSDeviceIsolation`、`TestDDNSGuardRemovesRequestCredentials`、`TestFederationOIDC`、`TestFederationLDAP` | 设备仅能更新授权记录，请求凭据受保护。外部移组收权，目录无响应时本地管理员仍可登录。 |
| A12 | `TestTopologyRedactionAndRevocation`、`TestCertificateWorkflowTwoTargetsAndReceiptRecovery`、`TestWorkflowChildDeploymentResolutionAndResume` | 隐藏节点及关联数量不返回。工作流子任务禁止独立重试，可核对部署结果后从原流程继续。 |
| A13 | `TestAssetLedgerEndpoints`、`TestAssetMoneyAndCalendar`、`TestClusterReadOnlyLists`、`TestClusterPolicyLifecycle`、`TestClusterNoTakeover` | 账单按币种计算。集群重列、UID 更换、人工改值、命名空间消失及停用均不触发误删。 |

`TestDNSPlanRESTLargePreview` 验证 10,001 组分至第 101 页，末页一组可新增。按源记录生成真实分组键，选择 9,999 和 10,000 组分别收到完整的风险确认清单，选择 10,001 组返回 `422 invalid_selection`。三次均未确认执行，写任务、风险计数和平台写入均无新增。

`TestDNSPlanConcurrentHistoryAndRecheck` 将同域写入、周期快照和独立 TLS 重查安排在同一数据库上。写入期间快照等待，TLS 重查完成。释放账户锁后重试读取 5 条最终记录，3 条写前记录仍可读取。

`TestDNSPlanRetention` 系列覆盖排队时取消和首次写入后取消。超过保留期的未发出明细可以回收，存在写入进度冲突、结果未知或失败明细的计划继续保留。父子计划、活动任务、未分发事件、待发通知和集群回执仍受保护。

无历史策略时，最后一个引用释放后回收旧快照及其独占密文分片，共享载荷与最新完整非空版本仍可读取。候选筛选后新增的恢复引用、基线、未决告警引用和延长的保留期均在事务内生效。101 份过期快照分两轮删除，采集中及未过期版本不受影响。

## 浏览器与操作证据

Kettu 内置浏览器在本会话不可用。使用本机 Chrome 和 Playwright 访问回环服务，12 个新增页面分别检查 1366、390、320 像素宽度，共 36 组。验证浅色与深色、桌面深层链接刷新、键盘命令面板、移动导航、横向溢出与控制台。独立 WebAuthn 虚拟认证器验证注册、登录、撤销会话及本地恢复。

- [平台能力桌面页](acceptance/1366-platform-evidence.png) 与 [跨云对照桌面页](acceptance/1366-dns-plans.png) 使用隔离管理员账号。
- [通行密钥手机页](acceptance/390-passkeys.png) 与 [外部身份源窄屏页](acceptance/320-identity-sources.png) 使用深色主题。
- 断线检查使用本地代理和真实 Worker。在首次执行日志到达后关闭 SSE 响应，浏览器携带前一条 `Last-Event-ID` 再次连接。两次订阅期间只收到一次本地 Webhook，刷新后成功状态和唯一一条开始日志仍可见。
- [撤权回归](../web/src/pages/dns-plans.test.tsx)分别模拟任务和日志接口返回 403。测试等待 React 完成本次更新后检查订阅关闭、详情和日志缓存移除，再推进 30 秒验证没有轮询或重新订阅。两个入口各重复 100 次通过。

## 停用与退出

1. 暂停扩大范围。清空 API 和 Worker 的 [写入方向](dns-plans.md) 并重启，暂停集群策略、历史采集和证书流程。保留记录授权、所有权、快照基线、原部署回执和审计。独立关闭 [证书核验](certificate-checks.md) 不会替代部署结果核对。
2. 对照任务、写前快照和平台回执。未知项先核对，部分完成项保留明细。已落地的 DNS 修改需逐项确认反向计划。恢复数据库不会撤销远端写入。手工部署核对后只从工作流恢复未完成分支。
3. 停用设备更新时设置 `DDNS_ENABLED=false` 并撤销对应设备。关闭通行密钥或外部身份源前验证本地应急管理员。外部身份映射最长有效 15 分钟，需立即撤销时在本系统停用来源或绑定。账单提醒单独关闭，或用 `DNSMGR_DISABLE_ASSETS=1` 停用资产模块。
4. 升级前冻结写入，保存匹配版本的可执行文件、归档、配置和单独保管的主密钥。按 [隔离演练](../deploy/checks/README.md) 在同引擎空库用原版和原密钥预演并恢复。核对备份时点后的变更、登录和对象后再切换，避免让旧程序直接连接升级后的库。

公开分发前先处理 [许可清单](distribution.md)。下一阶段可预留 1 至 2 个工作日准备隔离试点，仅开放一个明确的 Cloudflare 与 DNSPod 方向和少量普通新增组。建议至少观察 24 小时并覆盖两个完整周期，再根据未决项、重复写入、冲突率、积压和备份增量决定是否扩大。尚未执行该试点，未验证真实云平台、外部身份服务及真实集群。

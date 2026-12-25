# 平台能力和验证证据

管理员在「概览 → 平台能力」打开 `/platform-evidence`。先选择 DNS 解析、证书部署或 MCP 工具，再搜索平台标识、名称、操作或测试名称。多个词用空格分隔。选择验证等级可仅查看匹配操作。用 Tab 聚焦平台行，按 Enter 或空格展开各操作的证据。普通用户和单域登录会话无法进入该页面。

[完整矩阵](platform-matrix.md)与[站内数据](../web/src/generated/platform-evidence.json)由同一命令生成。两者只含可公开的静态目录和证据索引，不读取任何用户的账户、凭据或运行数据。页面没有外部请求和写入动作。管理员入口不提供额外的 API 权限。实际可用的 MCP 操作还受令牌、账户权限及域名授权限制。

## 证据如何解读

- **声明**来自适配器目录或工具注册表。核对日期和基线版本列在矩阵顶部。`2.3.3-dev` 表示基于 v2.3.3 的当前开发树，不改变发布版本。
- **模拟测试**仅代表指定测试在登记日期和版本通过。证据包含测试文件和函数名。测试一个部署目标的一种产品或一种配置，不能证明所有目的地和选项都可用。
- **真实只读**与**真实写入**分别登记。二者均需可公开的脱敏核验记录。模拟调用不会升级为真实联调。**未验证**表示对应等级没有已登记依据，不直接判断供应商是否支持该功能。

| 类别 | 声明来源和范围 | 首次核对 |
|---|---|---|
| DNS 解析 | [DNS 元数据](../server/internal/providers/dns/metadata.json)及[运行时能力](../server/internal/providers/dns/registry.go)，逐项实例化。仅统计 `category=dns`，排除仅提供证书验证的服务商。 | 23 个平台，236 项操作，166 项有模拟证据 |
| 证书部署 | [目录](../server/internal/providers/deploy/catalog.go)与[工厂](../server/internal/providers/deploy/factory.go)逐项匹配。离线实例化与配置校验、部署分开评估。 | 51 个平台，102 项操作，51 项有模拟证据 |
| MCP | [工具注册表](../server/internal/httpapi/mcp_tools.go)产生的工具名、作用域、操作名。 | 28 个工具，184 项操作，40 项有模拟证据 |

快照分页完整性是独立核查项。Cloudflare、DNSPod、Aliyun 的[专项样本](../server/internal/zoneplan/collect_test.go)检查正常页面、缺失或无效字段、零远端写入。其他服务商的普通列表测试不含该结论。跨云变更的可选平台、记录类型和权限以执行时的校验为准。矩阵不会放开任何试点。

## 维护、校验与撤回

使用 Node 26、Go 1.26.6+，先按仓库说明安装并构建前端。以下命令从仓库根目录执行。

~~~sh
(cd server && go run ./cmd/platform-evidence --check)
(cd server && go test -race -p 1 ./cmd/platform-evidence)
node .github/scripts/check-mocks.cjs
(cd web && npm test -- src/pages/platform-evidence.test.tsx)
~~~

[持续集成](../.github/workflows/evidence.yml)检查基线 23 / 51 / 28、工厂与目录身份、测试引用、生成文件和依赖声明。模拟核验脚本从生成结果提取引用，清除 DSN 环境变量，逐包串行运行指定的离线测试。缺失、失败或跳过均需复核。发布检查另执行生成文件校验及完整回归。

1. 变更适配器或工具时更新对应目录、工厂以及测试。核实计数变更后才调整 [catalog.go](../server/cmd/platform-evidence/catalog.go) 中的基线。不要用证书验证服务商补足数量。
2. 逐项审阅并跑通样本，在 [evidence.go](../server/cmd/platform-evidence/evidence.go) 按等级、日期和版本维护批次。每条记录指定类别、平台标识、操作名和来源。多标识与多操作按所有组合登记。模拟引用格式为 `server/..._test.go#TestName`，真实报告须是 `docs/` 下可公开的 Markdown。每个平台操作每个等级保留一条有效依据，替换前保留审查记录。
3. 若需撤回错误结论，只删除不成立的证据或纠正来源。保留原测试。复核声明日期与版本后，在 server 下执行 `go run ./cmd/platform-evidence --write`。重新构建前端并运行上述检查。没有数据库迁移、周期任务或需要撤销的远端操作。

# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 项目概览

DNS Manager（`github.com/dns-manager/dnsmgr/server`）是自部署的 DNS、证书与自动化管理系统：React 19 + TypeScript 前端、Go 后端，支持 MySQL 8.4、PostgreSQL、SQLite 三种数据库。React 构建产物写入 `server/internal/webui/dist/` 并由 `go:embed` 嵌入 Go 二进制，运行时不依赖单独前端目录。更详细的产品说明、发布与备份流程见 `README.md`、`AGENTS.md` 和 `.github/README.md`。

## 常用命令

环境要求：Go 1.26.6+、Node 26 / npm；race 测试需要 C 编译器。Go 不加载 dotenv，需手动导出环境变量（示例见 `server/.env.example`）。

**前端构建必须先于任何 Go 构建、测试或合同命令执行**：`server/internal/webui/embed.go` 使用 `//go:embed all:dist`，`dist/` 不存在时 Go 编译失败；`web/vite.config.ts` 已把输出目录设为该路径。

```bash
# 仓库根目录
npm --prefix web ci
npm --prefix web run lint
npm --prefix web run typecheck
npm --prefix web test          # vitest run
npm --prefix web run dev       # Vite 代理 /api 与 /health 到 127.0.0.1:18081（DNSMGR_API_TARGET 可覆盖）
npm --prefix web run build     # tsc -b && vite build，输出并清空 server/internal/webui/dist
# 单个前端测试
npm --prefix web test -- src/lib/records.test.ts
npm --prefix web test -- -t '部分测试名'
```

```bash
# server/ 目录
go build ./cmd/dnsmgr
go vet ./...
gofmt -l .                     # 或 gofmt -w
go test -race -p 1 ./...       # 数据库集成测试需串行（-p 1）
# 单个 Go 测试
go test ./internal/httpapi -run 'TestEmbeddedFrontend'
go test -race ./internal/contracts
go run ./cmd/contracts --check # 检查 OpenAPI 与 TS 类型是否最新
go run ./cmd/contracts --write # 重新生成 server/openapi.json 与 web/src/generated/contracts.ts
```

本地运行（需先 `npm --prefix web run build`）：

```bash
export DATABASE_DSN_FILE=/absolute/path/to/private-dsn   # 0600 权限文件；或 DATABASE_DSN
export STATE_DIR=/absolute/path/to/private-state
export LISTEN_ADDR=127.0.0.1:18081
export PUBLIC_URL=http://127.0.0.1:5173                  # 必须是 http(s) 源，不能带路径/凭据
cd server
go run ./cmd/dnsmgr migrate
go run ./cmd/dnsmgr serve    # 默认命令，如需可省略
go run ./cmd/dnsmgr worker   # 另一个终端，使用相同数据库与状态目录
```

其他 CLI：`version`、`backup --archive PATH --go-frozen`、`restore --archive PATH --go-frozen [--dry-run]`、`recover totp|password USERNAME`（`password` 需 `RECOVERY_PASSWORD_FILE`）。DSN 前缀决定数据库：MySQL DSN、`postgres://...`、`sqlite:/absolute/path.db`。

数据库集成测试通过环境变量提供隔离夹具，未配置时相应测试会跳过：

```bash
TEST_DATABASE_DSN_FILE=/path/to/isolated-dsn go test -race -p 1 ./internal/...
TEST_POSTGRES_DATABASE_DSN_FILE=/path/to/isolated-postgres-dsn go test -race -p 1 ./internal/store
BACKUP_TEST_SOURCE_DSN_FILE=... BACKUP_TEST_TARGET_DSN_FILE=... go test -race -p 1 ./internal/backup
BACKUP_CLI_SOURCE_DSN_FILE=... BACKUP_CLI_TARGET_DSN_FILE=... go test -race -p 1 ./cmd/dnsmgr -run '^TestBackupRestoreCLI$'
```

## 架构

### 后端进程与配置

- `server/cmd/dnsmgr/main.go` 是唯一二进制入口：加载 `internal/config`，用 `cryptobox.LoadOrCreate` 读取/创建 `MASTER_KEY_FILE`（默认 `$STATE_DIR/master.key`），`store.Open` 连接数据库；`migrate` 只升级本应用表结构；`serve` 启动 `httpapi.New(...).Router`（超时与优雅关闭在入口处）；`worker` 组装 `automation.Runner` 的全部 Handler 并运行 `automation.Worker`。
- 配置项：`DATABASE_DSN`/`DATABASE_DSN_FILE`（必填）、`SETUP_TOKEN`/`SETUP_TOKEN_FILE`、`STATE_DIR`、`MASTER_KEY_FILE`、`LISTEN_ADDR`、`PUBLIC_URL`（决定 Secure Cookie 与同源校验，不能带路径）、`WORKER_CONCURRENCY`（1–32）。

### 数据库抽象（关键）

- 应用 SQL 统一按 **MySQL 方言**编写（`?` 占位符、`UTC_TIMESTAMP(6)`、`DATE_ADD(... INTERVAL ...)`、`ON DUPLICATE KEY UPDATE`、`INSERT IGNORE`、`IF`、`JSON_OBJECT`、`FOR UPDATE SKIP LOCKED` 等）。`server/internal/database` 的 `DB`/`Tx`/`Conn` 包装器在非 MySQL 下通过 `rewrite.go` 即时改写为 PostgreSQL/SQLite SQL 并转换参数类型（时间格式等），`Raw()` 返回原生 `*sql.DB` 供 goose 使用且不改写。
- 新增或修改 SQL 时应保持 MySQL 风格并留意 `rewrite.go` 的转换覆盖范围；`ON DUPLICATE KEY UPDATE` 依赖 `rewrite.go` 中 `primaryKeys` 表名→主键映射，新增表若要注意。
- 迁移位于 `server/migrations/`（MySQL）、`migrations/postgresql/`、`migrations/sqlite/`，由 `migrations/embed.go` 的 `FilesFor(dialect)` 选择并用 goose 执行。修改表结构需在三个方言目录各新增编号迁移文件，不要改已应用的迁移。
- `store.Open` 打开两个连接池：`DB`（业务）与 `LockDB`（跨进程资源锁，避免长任务会话锁耗尽主池）。SQLite 首次连接创建文件并启用 WAL、外键、busy_timeout、`BEGIN IMMEDIATE`；资源锁使用相邻 `<db>.locks/` 目录中的文件锁；MySQL/PostgreSQL 使用专用连接的 advisory/session lock。

### HTTP API 与权限

- 路由全部集中在 `server/internal/httpapi/api.go` 的 `New`：`/api/v1/*`（chi 路由，JSON 响应 `send`/`fail` 格式 `{code,message,request_id}`）以及 `legacy.go` 的旧接口（`/api/...` 表单签名、`/quicklogin`、`/dmtask/status`、`/optimizeip/status`、`/cron`、`/qqbot/webhook`、`/webhooks/qq/{id}`，不在 `/api/v1` 下）。`Router.NotFound(a.static)` 提供内嵌 SPA：不存在的 `/api/*`、`/health/*` 返回 404 JSON；带扩展名的缺失静态资源保持 404；无扩展名路径回退 `index.html`（深链路由），`index.html` 为 `no-cache`。
- 认证中间件 `authenticate`：优先 `Authorization: Bearer <PAT>`，否则 `dnsmgr_session` Cookie。Cookie 会话的写请求（非 GET/HEAD）必须带 `X-CSRF-Token`（来自 `/auth/me` 的 `csrf_token`），且 `Origin` 必须与 `PUBLIC_URL` 同源；Bearer Token 免 CSRF。登录、验证码、域名临时登录链接、TOTP 在 `identity*.go`。
- 授权模型：`store.Principal` 携带 `User`、`DomainID`、`Scopes`（`dns:read`/`dns:write`/`admin`）、`Token`/`TokenHash`。`Store.CanDomain(ctx, p, domainID, action)` 统一判定；`a.admin(w,r)` 要求 `p.Admin() && p.AllowsScope("admin")`。提交任务时通过 `store.Submission(p)` 把提交者权限冻结进任务上下文（`JobSubmission`），Worker 执行时恢复同一权限（`Runner.principal`），不会提升域名会话或受限 Token 的权限。保持所有新接口的权限检查与 `authorizeDomain`/scope 检查一致。
- 请求解析统一用 `a.decode`（限制 2MB、`DisallowUnknownFields`、只允许单个 JSON 对象），错误信息为中文。响应返回前用 `redactJSON`/`redaction` 脱敏；`markSecretFields` 与 `mergeSecrets` 保证密钥字段不回显、空值编辑不覆盖已有密钥。

### 通用对象（objects）与任务

- 多数管理资源（`certificates`、`issuer_accounts`、`deploy_accounts`、`deployments`、`monitors`、`schedules`、`optimizations`、`notification_channels`、`delegations`、`aliases`、`categories`、`proxy_profiles`）存放在通用 `objects` 表：`kind + name + domain_id + owner_id + data_ciphertext + version`，数据 JSON 整体用 `Box.Seal("object:"+id, ...)` 加密。允许的 kind 列表同时硬编码在 `httpapi/resources.go` 的 `objectKinds`、`contracts/catalog.go` 的 `objectKinds` 和前端 `pages/objects.tsx` 的 `configs`；新增 kind 需同步。`object_configuration.go` 的 `configurationData` 与 `mergeSecrets` 限制可编辑字段、阻止更换平台/签发参数并保留运行时字段（checkpoint、指纹等）；`DELETE` 前检查引用与未完成任务（`objectInUse`）。
- 所有 `/objects/{kind}` 接口仅管理员可用，支持 `GET/POST/PATCH/DELETE` 和 `POST /objects/{kind}/{id}/actions/{action}`。动作（`execute`、`test`、`renew`、`revoke`、`preview`、`quota` 等，见 `httpapi/jobs.go`）通常提交异步任务。
- 任务系统（`store/jobs.go`、`automation/worker.go`）：`jobs` 表含状态、`attempt/max_attempts`、租约（`lease_owner`/`lease_until`）、`fencing_token`、加密的 `payload/checkpoint/result/context`、幂等键与 `occurrence_key`。Worker 并发循环 `ClaimJob`（`FOR UPDATE SKIP LOCKED`），执行期间每秒续租并检查取消；完成/写检查点等写入都带 `lease_owner + fencing_token + lease_until` 条件，失去租约即放弃（`ErrLeaseLost`）。Handler 返回的哨兵错误决定终态：`PartialError`→partial、`UnknownError` 或带 `UnknownResult()` 的外部错误→unknown（`ErrResultUnknown` 阻止同资源继续写，需人工 `reconcile`）、`RetryError`→重试、`DeferredError`→窗口等待、`ErrCancelled`→cancelled。任务事件/日志通过 SSE/轮询接口暴露。
- `automation.Runner` 注册 Handler：`record_batch`、`schedules`、`monitors`、`optimizations`、`certificates`、`deployments`、`issuer_accounts`、`deploy_accounts`、`notification_channels`、`delegations`、`proxy_profiles`。`Runner.Tick` 每 5 秒扫描启用的对象（监控频率、定时规则、证书自动续签、部署指纹变化）并通过 `enqueueDue` 创建任务；Worker 还每秒投递通知 outbox（`notification_outbox` 与业务事件队列 `store/runtime.go`），每分钟执行清理与域名到期刷新。`Worker.execute` 用 `lockJobResources` 加跨进程资源锁（键如 `object:<id>`、`dns-account:<id>`、`schedule:<id>`），锁忙按 `RetryError` 退避。崩溃恢复/挑战意图（`dns_challenge_intents`）见 `certificate_recovery_test.go` 等测试。
- Provider 端口在独立包中且不依赖存储：`internal/providers/dns`（接口 `Provider`，由 `metadata.json` 嵌入描述列表，`registry.go` 的 `implemented` 与 `NewWithOptions` 按 kind 构造，记录 CRUD/线路/能力等；`reconcile.go` 处理不确定响应）、`internal/providers/deploy`（`Catalog` + `factory.go`，`Provider{Validate,Deploy}`，本地路径白名单/可信 hooks 选项）、`internal/providers/cert`（`Catalog`，ACME/云证书、Checkpoint/Challenge）。网络请求统一走 `store.HTTPClient(ctx, cfg, timeout)` → `internal/transport.Client`，支持 HTTP/HTTPS/SOCKS4/4a/5/5h 代理与账户级 `proxy_url`/全局 `network` 设置。

### 加密、备份与恢复

- `cryptobox.Box` 用 `STATE_DIR/master.key`（32 字节，base64，0600）做 AES-GCM；`Seal(scope, data)` 产出 `v1:<base64>`，scope 绑定用途（如 `account:<id>`、`object:<id>`、`notification:<id>`、`legacy-api:<user>`）。密钥文件丢失则密文无法解密；主密钥不包含在备份归档内。
- `internal/backup` 按数据库全表导出/校验/加密写入归档（`Capture`/`Write`/`Read`/`Restore`），恢复要求同引擎、同表结构、同主密钥且目标库为空（可 `--dry-run`）；`server/cmd/dnsmgr/backup.go` 提供 CLI。`recovery.go` 本地恢复账号会撤销会话与 PAT 并写审计。
- `internal/privatefile` 强制密钥/敏感文件权限；`internal/redaction` 与前端配合遮蔽密钥；日志与 API 错误不得泄漏原始密钥或内部错误（`a.internal` 只记录 `error_type`，对外返回通用消息）。

### API 合同生成（强耦合约束）

- `server/cmd/contracts --write/--check` 调用 `internal/contracts`：用 `chi.Walk(httpapi.New(nil, config.Config{}).Router)` 枚举真实路由，用 AST 读取 handler 中传给 `a.decode` 的请求类型与 `send` 的响应类型，并注册 Go DTO。任何未在 catalog 中登记的 public 路由、无法解析的模型或私有运行时字段暴露都会导致 `--check` / `TestExecutableRouteCoverageAndGeneration` 失败。
- 新增/修改路由、请求字段、响应 DTO、对象 kind 后，在 `server/` 运行 `go run ./cmd/contracts --write`，提交生成的 `server/openapi.json` 与 `web/src/generated/contracts.ts`，再运行 `--check` 与 `go test -race ./internal/contracts`。生成文件带权限检查且被标注为生成产物，不要手改。

### 前端

- 真正入口是 `web/src/main.tsx`：React 19 + React Router（`BrowserRouter`）+ TanStack Query + `AuthProvider`/`ThemeProvider`（`web/src/lib/context.tsx`）+ `AppShell`（`web/src/components/shell.tsx`）。页面按路由懒加载自 `web/src/pages/*`：`/login`、`/domain-login`、`/`（总览）、`/accounts`、`/domains`、`/domains/:id`、`/tools`、`/objects/:kind`（通用资源页，配置驱动，覆盖证书/监控/定时/优化/通知/代理等）、`/jobs`、`/jobs/:id`、`/users`、`/security`、`/tokens`、`/settings`、`/audit`、`/cloudflare`。管理员页面由 `Protected admin` 包裹；域名会话只能看到 `/domains`、`/audit` 等有限导航。
- `web/src/App.tsx` 与 `web/src/features/*`、`web/src/api/client.ts` 是未被 `main.tsx` 引用的旧版界面/客户端；现用 API 层为 `web/src/lib/api.ts`（`api()` 通用请求、`apiOperation()` 基于生成合同的强类型调用，自动附加 `X-CSRF-Token`、处理 401 `dnsmgr:unauthorized` 事件）与 `web/src/generated/contracts.ts`。修改现有页面时跟随 `pages/` + `lib/api.ts` 的写法，不要误改旧 `features/` 代码。
- 样式：`web/src/styles.css` 与 `web/src/styles/app.css`（Tailwind 4 通过 `@tailwindcss/vite` 接入，主题用 `data-theme`/`data-density`/`data-reduce-motion`），`index.html` 内联脚本在首屏前设置主题避免闪烁。通用组件在 `web/src/components/ui.tsx`、`ui/primitives.tsx`。表单/校验逻辑多为 `web/src/lib/*.ts`（records、provider-fields、smart-records、record-files 等）并有对应 Vitest 测试。
- 测试：Vitest + jsdom + Testing Library，配置在 `web/vite.config.ts`（`src/**/*.test.{ts,tsx}`，setup 为 `web/src/test/setup.ts`）。修改页面后按 `AGENTS.md`/`README.md` 手动冒烟：登录、路由刷新（SPA 回退）、表单错误、浅/深/系统主题、移动布局、键盘操作与浏览器控制台。

## 修改时的注意事项

- 保持 CSRF、作用域授权、密钥脱敏、跨进程资源锁与租约 fencing 不被削弱；写操作的状态变更与审计/事件/outbox 通常在事务中一起提交（参考 `store/runtime.go` 的 `SaveObjectRuntime`）。
- 前端构建产物与 `web/src/generated/contracts.ts` 的改动都可能需要重新运行 `npm --prefix web run build` 和 `go run ./cmd/contracts --write`；Go 命令前确保 `server/internal/webui/dist/` 存在。
- 数据库集成测试与备份恢复测试必须使用隔离数据库和串行 `-p 1`，严禁连接生产库或真实域名；凭据只能通过 0600 的 `*_DSN_FILE` 文件供给。
- 回复/界面文案为中文；代码遵循现有风格（Go 用 `gofmt`/tabs，错误用 `%w` 包装，导出符号写 godoc；React 组件 PascalCase；复用 `styles.css` 的语义类与 CSS 变量）。
- 提交/发布：仓库无既有提交模板；发布由 `.github/workflows/release.yml` 在 `main` 的 `VERSION` 变更或手动触发时执行（版本格式如 `2.21`、`2.22-rc.1`，同一版本标签不能指向不同提交），流程包含前端检查、Go vet/合同/race 测试、SQLite/MySQL/PostgreSQL 隔离集成测试、六平台静态二进制与 GHCR 镜像。根目录 `Dockerfile` 用于本地从源码构建镜像（README 中提到的 `deploy/` Compose 目录当前不在本仓库中，`.github/README.md` 为主管发布说明）。

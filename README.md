# DNS Manager · React + Go

面向自部署的 DNS、证书与自动化管理系统。新版采用 React 19 + TypeScript 和 Go，支持多用户、域名权限和旧 API 兼容。默认浅色，支持深色和系统主题；界面使用中性灰、细边框、编辑抽屉、命令面板、柔和光带和数据就绪后的退潮揭示。

本项目基于上游 [netcccyun/dnsmgr](https://github.com/netcccyun/dnsmgr.git) 重构，当前功能对齐基准为提交 [`24c9e1af7c0950a8d225666fcae5c0748397882a`](https://github.com/netcccyun/dnsmgr/commit/24c9e1af7c0950a8d225666fcae5c0748397882a)，由 `UPSTREAM_COMMIT` 记录。

已有实例的数据由用户自行手动迁移：在新实例中重新配置账户、权限与自动化任务，并通过界面导入 DNS 记录或证书。项目不提供读取旧数据库的迁移工具。

API 契约为 [server/openapi.json](server/openapi.json)（OpenAPI 3.1），前端生成类型为 [web/src/generated/contracts.ts](web/src/generated/contracts.ts)；生成与一致性检查命令见下方“验证”。

107 项业务功能、此前 19 组差距的补齐结果和验证依据见 [与彩虹 DNS 全量功能对照](docs/full-feature-comparison.md)；近期增量实现与验收记录见 [上游功能核对与验收](docs/upstream-parity.md)。

M0–M7 的范围见 [开发计划](docs/development-plan.md)。[隔离验收与回退](docs/acceptance.md) 列出了实测结果、限制和停用步骤。生产启用前请核对 [平台能力矩阵](docs/platform-matrix.md)、[验证依据](docs/platform-evidence.md) 和 [分发许可待办](docs/distribution.md)。

- DNS 运维可查阅 [跨云计划](docs/dns-plans.md)、[批量风险](docs/batch-risk.md)、[区域快照](docs/zoneplan.md)、[历史告警](docs/history.md)、[解析拓扑](docs/topology.md) 和 [集群同步](docs/cluster-sync.md)。
- 身份与权限可查阅 [记录授权](docs/record-grants.md)、[DDNS 设备](docs/ddns.md)、[外部身份源](docs/identity-sources.md) 和 [通行密钥](docs/passkeys.md)。
- 证书与资产可查阅 [证书核验](docs/certificate-checks.md)、[证书工作流](docs/certificate-workflows.md) 和 [域名资产](docs/assets.md)。

## 功能

- 多用户与逐域名读写权限、TOTP、可配置登录验证码、临时域名登录链接、Scoped PAT 和 CSRF。
- 23 个 DNS 平台原生适配器（含 Dynadot）：记录 CRUD、线路、TTL、平台支持的状态／备注／权重／分组／别名／日志；分页及全量导出。
- JSON、CSV、TSV、BIND、XLS/XLSX 导入预览；智能解析、跨域名搜索与原域名内批量编辑。
- 平台创建新域名、批量登记与多选管理、到期筛选；解析高级筛选、逐记录权重、XLSX 导出及按主机名跨域名改值预览。
- Cloudflare Custom Hostnames、Fallback Origin、DCV、TXT 目标、Tunnels、Ingress、CIDR/Hostname Routes 与 DNS 联动。
- ACME／云证书签发、DNS challenge/CNAME 委托、RSA/ECDSA、续签、吊销、PEM/PFX 导入导出和 51 个部署平台适配器（含 SamWaf、Kangle 多站点和 EasyPanel）。
- HTTP/TCP/ICMP 监控、主备与条件容灾、时区调度、IPv4/IPv6 优选 IP、域名及证书到期提醒。
- MySQL、PostgreSQL 或 SQLite 持久化任务、租约与 fencing、跨进程资源锁、逐项结果、SSE 日志、取消和人工核对后的恢复；通知 outbox。
- AES-GCM 加密凭据、私钥专用下载接口、审计与备份恢复。
- 手动证书原位替换；自动化与证书/部署批量管理、记录选择器、策略切换历史、业务统计及管理员密码重置。

未提供真实平台凭据的集成仍需要部署者联调；协议夹具、目录登记和编译成功不代替真实签发或部署。

### Excel 导入和部署核对

XLSX 导出将多值记录按值分行。编辑后重新导入时，请保留每组的所有行和 `rrset`、`rrset_size` 两列。预览会检查启用状态、代理状态和 MX 优先级。若目标平台无法保留停用或代理状态，相关记录会被拦截。华为云同组 MX 的优先级不一致时，整组无法提交。

部署任务出现 `unknown` 或 `partial` 时，先在目标平台逐项核对。所有目标完成后才能确认成功，确定各目标均未写入后，才可选择“确认没有发生任何外部写入”并重试。若旧版还留有被这次提交拦截的后继任务，请先核对原任务，再对确实未发出请求的后继任务确认未写入。

## MCP 接入与在线更新

MCP 提供上游同名的 28 个工具，并按本项目的 API 扩展动作。资源使用本项目查询返回的 UUID；参数以本项目 OpenAPI 为准。常用旧字段（如记录的 subdomain、recordid 和列表的 kw、pagesize）保留别名转换。

- Tunnel 的 public_hostname_save / public_hostname_delete 可传 hostname、path、service，按主机名和路径修改单条规则，保留其他配置，并检查配置版本。也可在 body 中提交完整的 config、version、sync_dns。自动同步仅清理本项目创建且仍可验证所有权的 DNS。
- 记录的 weight_update 支持原生 record_id、weight 单条写入，也支持 subdomain、type、line、status 和 weights 对象批量设置。批量结果逐项返回；部分失败时 isError 为 true。
- Custom Hostnames 批量动作支持 hostname_ids、ssl_method、min_tls_version；更新时空的 TLS 字段保留原值，部分失败会返回每项目标的结果。
- 监控、定时与优选任务接受 tools/list 中列出的旧字段；局部编辑保留省略配置。列表支持旧 kw、pagesize、状态和查询类型转换；自动化和证书写入仍受本项目校验及资源版本限制。
- dmonitor_query 的 overview/info 返回策略统计，logs 按策略 id 查询；clean_logs 清理历史视图并保留审计。证书/部署 show_log 可用 processid 或资源 id 查询最近任务日志。
- optimizeip_query 的 api_balance 查询系统默认来源，未配置默认时汇总任务来源；系统设置中的默认来源用于新建时复用，现有任务保留来源配置快照。
- cert_order_manage 的 aid=-1 可手动导入，edit 提交 fullchain/privatekey 可替换原材料。管理员 cert_order_query/get 经专用下载和审计返回完整链及私钥，include_pfx 可附带 Base64 PFX。PFX 密码采用返回值中的 pfx_password；原生下载接口允许自定义密码。

在“API 凭据”创建带有效期的凭据，使用 Streamable HTTP 连接同源 `/mcp`，通过 `Authorization: Bearer <PAT>` 认证。`tools/list` 按权限返回工具。`dns:read` 用于域名与记录查询，`dns:write` 用于解析变更，管理员可额外授权 `admin` 管理账户、证书和自动化。先用 `domain_query` 的 `list` 获取域名 ID，再调用 `record_query` 的 `list`。路径参数填在 `arguments` 中，筛选条件放在 `query`，写入配置放在 `body`。批量解析与签发、部署等异步操作可在任务中心查看结果。

管理员在“在线更新”（`/system/update`）检查本仓库的 GitHub 稳定版。正式版本按系统和架构下载发布包，校验 `checksums.txt` 和包内版本，替换可执行文件并将旧版保存在同目录的 `.previous` 后缀文件。更新后重启 `dnsmgr run` 会先升级表结构再启动 API 和 Worker；拆分运行时停止两者、执行 `dnsmgr migrate` 后再启动。开发构建可检查版本，容器部署使用镜像升级流程。

## Docker Compose 启动

默认只需要一个应用容器：同一个 Go 进程同时提供网页/API、任务执行、调度、通知和到期刷新。前端已嵌入二进制，不需要挂载前端目录；SQLite 模式也无需数据库容器。

仓库根目录 [compose.yaml](compose.yaml) 可直接用于单容器构建；已有部署保留原来的 `.env`、项目名和 `dnsmgr_state` 卷。将原 Compose 的两个服务替换为此文件中的 dnsmgr 服务后，在原部署目录运行：

```bash
docker compose up -d --build --remove-orphans
docker compose logs --tail=80 dnsmgr
```

该命令从当前源码构建本地镜像，并移除原先单独的 Worker 容器。GHCR 的远端 `latest` 只有发布后才包含这些改动；仅修改 Compose 不会更新旧镜像中的程序。

首次安装可从 [server/.env.example](server/.env.example) 选择数据库连接参数。SQLite 设置 `DATABASE_DSN=sqlite:/data/dnsmgr.sqlite`，数据库文件和主密钥随 `dnsmgr_state` 卷保留。使用外部 MySQL/PostgreSQL 时继续沿用现有 DSN；`DATABASE_DSN_FILE` 必须指向容器内实际可读的私有文件。远程首次安装需要随机 `SETUP_TOKEN` 或 `SETUP_TOKEN_FILE`，用于安装页创建首个管理员。密码至少12个字符且不超过72字节。

Compose 保留 host 网络、8900端口和外部 `PUBLIC_URL` 配置；按实际域名调整 `PUBLIC_URL`，让反向代理转发到8900端口。程序使用 UID 10001，保留卷内 `/data/master.key`。容器停止宽限期为30秒，程序会同时停止 HTTP 和 Worker；在途任务继续使用现有租约和检查点恢复机制。

默认 `run` 命令会在启动 API/Worker 前自动完成数据库表结构迁移，迁移失败时退出。`/health/live` 检查进程，`/health/ready` 检查数据库，旧 `/dmtask/status` 检查 Worker 心跳。需要拆分扩容时再分别使用 `serve` 和 `worker`，两者须共享同一数据库和主密钥。

平台账户、CA 和通知渠道均在界面填写。账户启用代理前，在“系统设置”配置默认代理；支持 HTTP/HTTPS/SOCKS4/4a/5/5h。本地证书部署需先把 `/exports` 加入允许目录并挂载输出目录；SSH 需填写验证过的主机密钥。

## 本地开发

需要 Go 1.26.6+、Node 26 和 npm；数据库选择 MySQL 8.4、PostgreSQL 或 SQLite。SQLite 使用纯 Go 驱动，无需数据库服务或 C 编译器。精确依赖版本由 `server/go.mod` 与 `web/package-lock.json` 锁定。

必须设置 `DATABASE_DSN_FILE` 或 `DATABASE_DSN`，应用按 DSN 自动选择数据库。推荐将 DSN 存入权限为0600的私有文件，内容选择下面一项。MySQL 原有 DSN 格式保持兼容；MySQL/PostgreSQL 先创建仅供开发的数据库。

| 数据库 | DSN 文件内容示例 |
| --- | --- |
| MySQL | `dnsmgr:EXAMPLE_PASSWORD@tcp(127.0.0.1:3306)/dnsmgr_dev` |
| PostgreSQL | `postgres://dnsmgr:EXAMPLE_PASSWORD@127.0.0.1:5432/dnsmgr?sslmode=disable` |
| SQLite | `sqlite:/absolute/path/to/dnsmgr.db`；Windows：`sqlite:C:/path/to/dnsmgr.db` |

PostgreSQL 的 `sslmode=disable` 仅用于本机开发；生产连接使用 `sslmode=verify-full` 并配置可信 CA。不要使用生产数据库运行开发或集成测试。

SQLite 首次连接自动创建数据库文件并启用 WAL、外键、10秒锁等待和 `BEGIN IMMEDIATE` 写事务。API 与 Worker 必须使用同一个规范绝对路径，并对数据库、`-wal`／`-shm` 文件和相邻 `.locks/` 目录具有读写权限；`.locks/` 使用操作系统文件锁协调进程，运行中不要删除。SQLite 适用于单机本地磁盘，不支持网络文件系统或多主机扩展；多实例部署可选择 MySQL/PostgreSQL。无论使用哪种数据库，都须保留相同的 `STATE_DIR/master.key`。

从仓库根目录先构建前端，再运行 Go。`npm run build` 由 Vite 直接输出到忽略的 `server/internal/webui/dist/`，供 `go:embed` 编译；每次前端构建会清理该目录中的旧资源。首次运行任何 Go 构建、测试或合同命令前都需要此步骤。前端修改后重新构建二进制即可更新内嵌页面。

```bash
npm --prefix web ci
npm --prefix web run build
export DATABASE_DSN_FILE=/absolute/path/to/database-dsn
export STATE_DIR=/absolute/path/to/private-state
export LISTEN_ADDR=127.0.0.1:18081
export PUBLIC_URL=http://127.0.0.1:5173
cd server
go run ./cmd/dnsmgr run
```

`run` 会先初始化或升级本应用的数据库表结构，然后在同一进程提供 HTTP API、执行异步任务、运行调度器、发送通知并维护 Worker 心跳。它不导入旧实例数据。

需要只启动 API 时仍可使用 `go run ./cmd/dnsmgr serve`；需要独立扩容后台任务时使用 `go run ./cmd/dnsmgr worker`。这两个命令保留给拆分部署场景。前端在仓库根目录运行：

```bash
npm --prefix web run dev
```

Vite 默认代理到 `127.0.0.1:18081`；可用 `DNSMGR_API_TARGET` 覆盖。Go 不自动读取 `.env`，按 [server/.env.example](server/.env.example) 导出环境变量。直接访问 Go 内嵌前端时，把 `PUBLIC_URL` 改为该服务的实际地址。运行已编译二进制无需 Node、单独的前端资源目录或 `WEB_DIR`。

## 验证

```bash
npm --prefix web ci
npm --prefix web run lint
npm --prefix web test
npm --prefix web run build
cd server
go build ./cmd/dnsmgr
go vet ./...
go test -race -p 1 ./...
go run ./cmd/contracts --check
```

`go test -race ./internal/httpapi -run 'TestEmbeddedFrontend'` 验证内嵌首页、SPA 深层路由、静态资源与不存在资源的响应，不需要数据库。race 检查需要可用的 C 编译器；SQLite 表结构、存储和备份测试自动使用临时数据库文件，未配置隔离服务端数据库时，对应集成测试会跳过。

前端单元与组件检查使用 Vitest 和 Testing Library，由 `npm --prefix web test` 执行。修改页面后，在本地隔离实例手动检查登录、路由刷新、表单错误、浅／深主题、移动布局、键盘操作和浏览器控制台。

生成接口合同在 `server/` 使用 `go run ./cmd/contracts --write`，同步更新 OpenAPI 与前端生成类型；`go run ./cmd/contracts --check` 验证实际路由、Go 模型和 TypeScript 产物，合同 race 检查使用 `go test -race ./internal/contracts`。

应用集成和备份全表恢复测试使用专用隔离数据库：

```bash
# 以下命令从 server/ 运行，且已完成前端构建。
TEST_DATABASE_DSN_FILE=/path/to/isolated-dsn go test -race -p 1 ./internal/...
TEST_POSTGRES_DATABASE_DSN_FILE=/path/to/isolated-postgres-dsn \
go test -race -p 1 ./internal/store
BACKUP_TEST_SOURCE_DSN_FILE=/path/to/source-test-dsn \
BACKUP_TEST_TARGET_DSN_FILE=/path/to/target-test-dsn \
go test -race -p 1 ./internal/backup
BACKUP_CLI_SOURCE_DSN_FILE=/path/to/source-test-dsn \
BACKUP_CLI_TARGET_DSN_FILE=/path/to/target-test-dsn \
go test -race -p 1 ./cmd/dnsmgr -run '^TestBackupRestoreCLI$'
```

数据库集成会写入并删除夹具，请串行运行包（`-p 1`）。PostgreSQL 存储测试在专用测试数据库内创建独立临时 schema，测试账户需要创建 schema 的权限。真实 API/Worker/Compose 检查的步骤与前提见 [隔离实例验收](deploy/checks/README.md)。

## 发布包

GitHub Actions 在 `main` 分支的 `VERSION` 变更时自动发布，也可手动运行 **Build and Release**。版本支持 `2.21`、`2.21.1`、`2.22-rc.1` 等格式；同一版本的标签不能改指向另一提交。配置与权限说明见 [.github/README.md](.github/README.md)。

发布前执行前端 lint／单元测试、Go 静态检查、接口契约检查及 SQLite、MySQL、PostgreSQL 隔离测试；前端只构建一次，各平台二进制共用内嵌资源。GitHub Release 提供 Linux、macOS、Windows 的 amd64／arm64 包及 `checksums.txt`：

- Linux／macOS：`dnsmgr_<版本>_<系统>_<架构>.tar.gz`，macOS 系统名为 `darwin`。
- Windows：`dnsmgr_<版本>_windows_<架构>.zip`。
- 包内包含二进制、`VERSION`、本 README、`config.env.example` 和 `UPSTREAM_COMMIT`；配置示例不包含实际凭据。运行无需 Node 或单独的前端目录。

下载所需压缩包与 `checksums.txt` 后，使用 GNU `sha256sum` 验证已下载文件：

```bash
sha256sum --ignore-missing -c checksums.txt
```

解压后按 `config.env.example` 设置环境变量，再运行 `dnsmgr run`；它会自动完成数据库结构升级并同时启动 API 和 Worker。需要拆分时再分别运行 `dnsmgr migrate`、`dnsmgr serve` 和 `dnsmgr worker`。Go 不自动加载该配置文件。`dnsmgr version` 显示构建时的版本。

双架构容器镜像发布到 `ghcr.io/<仓库所有者>/<仓库名>`（小写），直接复用 Linux 发布包中的二进制。可使用 `<版本>`、`v<版本>`、`sha-<提交 SHA>` 标签；`latest` 仅在默认分支的正式版本更新。

## 升级与恢复

升级前停止写入和 Worker，保存数据库及 `/data/master.key`，再构建新镜像并运行 `dnsmgr migrate` 升级本应用的表结构；使用 `dnsmgr run` 时也会在启动前自动检查并升级结构。密钥丢失将无法解密凭据。`docker compose down` 保留卷；带 `-v` 会删除数据卷，不用于常规升级。

升级旧库时，服务首次启动前会校验已有密文，耗时随数据量增加。服务启动时在 `settings` 中写入主密钥校验标记，后续启动验证该标记。已有数据时不会自动补建缺失的密钥。若校验失败，请停止升级，核对数据库和原状态卷是否匹配，并保留原密钥与备份。

停止 API 和 Worker 后执行完整备份。

```bash
docker compose stop dnsmgr
docker compose run --rm --no-deps dnsmgr backup --archive /data/backup.enc --go-frozen
```

备份归档不包含主密钥；另行安全保存 `master.key`、Compose secrets 与 `/exports`。恢复要求**相同数据库引擎、匹配的表结构、相同主密钥，以及已初始化但没有应用数据的目标数据库**，执行 `restore --archive /data/backup.enc --go-frozen --dry-run` 后再正式恢复。未记录数据库引擎的旧归档按 MySQL 处理；不支持通过备份跨引擎转换数据。SQLite 使用应用备份命令时也须停止 API/Worker，不要只复制仍在写入的 `.db` 文件。恢复不会回滚远端 DNS、CA 或云部署的实际状态，需核对远端。

预演请使用 `--go-frozen --dry-run`，或写作 `--go-frozen=true --dry-run`。命令会拒绝用空格分隔的 `--go-frozen true` 及其他多余参数。预演会回滚插入的业务行，MySQL 自增计数器仍可能前移。SQLite 目标文件须已创建并完成迁移。

本地恢复账户：`dnsmgr recover totp USERNAME`；恢复密码需 `RECOVERY_PASSWORD_FILE=/private/password-file dnsmgr recover password USERNAME`。密码文件必须0600，命令会撤销该用户的会话与 PAT，并写审计。

## 目录

| 目录 | 用途 |
| --- | --- |
| `web/` | React 页面、组件、主题／加载、Vitest 与 Testing Library |
| `server/` | Go HTTP API、适配器、自动化 Worker、备份恢复与数据库表结构升级 |
| `compose.yaml` | 单容器构建与运行配置 |
| `deploy/checks/` | 使用临时数据库与本地Webhook的容器验收脚本 |

## 许可与分发

**公开分发待定。** 本项目的授权范围与对应源码提供方式待权利人书面确认。上游 MIT 声明见 [NOTICE](NOTICE)，依赖许可见 [第三方声明](THIRD-PARTY-LICENSES.md)。这些文本保留各自适用范围内的授权。

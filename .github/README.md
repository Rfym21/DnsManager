# 编译与发布

[workflows/release.yml](workflows/release.yml) 使用仓库自带的 `GITHUB_TOKEN` 创建 GitHub Release 并推送 GitHub Container Registry（GHCR）镜像，无需 Docker Hub 账号或额外 Token。

公开分发待定。发布前请查阅 [NOTICE](../NOTICE) 与[权利人确认清单](../docs/distribution.md)。[平台证据与声明校验](workflows/evidence.yml) 只读运行，不触发发布。

## 触发与版本

- 自动：向 `main` 分支推送包含根目录 `VERSION` 变更的提交。
- 手动：在 **Actions → Build and Release → Run workflow** 选择分支。工作流先提交到默认分支，GitHub 才会显示手动入口。
- Pull Request 不会触发发布。

版本读取所选提交的 `VERSION`，支持 `2.21`、`2.21.1`、`v2.21` 和 `2.22-rc.1`；不支持 `+` 构建元数据。Release 标签统一为 `v<版本>`。新提交发布前应增加版本；已有标签若指向另一提交，工作流会在构建前失败。同一提交可以重新运行。

Go 二进制通过构建参数注入版本，运行 `dnsmgr version` 查看；包内 `VERSION` 保留原文件内容。含 `-rc.1`、`-beta.1` 等后缀的版本标记为预发布，不更新 `latest`。

## 检查与构建

发布前检查前端 ESLint、Vitest，Go vet、接口契约及 race 测试；数据库使用临时 SQLite 文件和隔离 MySQL 8.4／PostgreSQL 18 服务，不需要仓库凭据。

使用 Node 26 与 `web/package-lock.json` 安装依赖，前端只构建一次，直接输出到 `server/internal/webui/dist/`。Go 版本读取 `server/go.mod`，六个平台共用内嵌前端，以 `CGO_ENABLED=0` 构建。

| 系统 | 架构 | Release 资产 |
| --- | --- | --- |
| Linux | amd64、arm64 | `dnsmgr_<版本>_linux_<架构>.tar.gz` |
| macOS | amd64、arm64 | `dnsmgr_<版本>_darwin_<架构>.tar.gz` |
| Windows | amd64、arm64 | `dnsmgr_<版本>_windows_<架构>.zip` |

压缩包包含二进制、`VERSION`、`README.md`、`config.env.example`（来自 `server/.env.example`）和 `UPSTREAM_COMMIT`；六个平台均随附并回读校验 `NOTICE`、`THIRD-PARTY-LICENSES.md`，将来若有 `LICENSE` 也随包保留。两条镜像构建路径均在 `/usr/share/doc/dnsmgr/` 安装并检查声明。Release 提供 SHA256 `checksums.txt` 和自动生成的发布说明，不打包运行数据或实际凭据。

容器任务通过 [docker/Dockerfile](docker/Dockerfile) 复用 Linux 发布包中的二进制，组装 `linux/amd64` 与 `linux/arm64` 镜像，不重复编译。镜像默认运行 `dnsmgr run`，在一个容器中启动 API 和 Worker，并自动迁移表结构；单独的 `serve`、`worker` 命令继续可用。根目录 `Dockerfile` 用于本地从源码完整构建。全部检查、六平台构建和镜像推送成功后才创建或更新 Release。

## 镜像与 GitHub 设置

镜像地址由当前仓库生成，格式为 `ghcr.io/<仓库所有者>/<仓库名>`，全部小写。容器任务只推送 `<版本>`、`v<版本>` 和 `sha-<完整提交 SHA>` 三个固定标签，并输出多架构镜像摘要。

```sh
docker pull ghcr.io/<仓库所有者>/<仓库名>:2.21
```

仓库须启用 GitHub Actions，允许发布任务申请 `contents: write`、`packages: write`。首次推送后，若需要匿名拉取，在 **Packages → 对应包 → Package settings** 将可见性设为 **Public**；复用已有 GHCR 包时，须允许本仓库的 Actions 访问。

## 最新版与重试

发布任务在写入前重新检查 Git 标签指向，并核对三个镜像标签都指向本次构建的双架构摘要。即使只重跑失败任务，也会重新读取 GitHub 最新正式版和 GHCR `latest` 的两个平台版本。两处 `latest` 共用[同一个判断](scripts/release.cjs)。

- 仅默认分支的正式版可以推进 `latest`。按主、次、补丁版本的数值逐段比较，省略补丁号按零计算。候选版本若低于任一当前版本，仍可更新该版本的固定标签和发布资产，保留两个 `latest`。`2.21` 与 `2.21.0` 同级，不能相互替换。
- 首次发布时，GitHub 查询返回 404 后还会确认没有已发布的正式版。已有正式版时，若 GHCR 缺失 `latest`，先重跑当前 GitHub 正式版。读取权限不足、版本无法识别、不同架构的版本不一致或固定标签校验失败时，任务会在更新最新版前停止。
- GitHub Release 成功后，工作流才按摘要为多架构镜像添加 `latest` 并回读摘要。两处操作无法原子提交。若最后一步失败，可对同一版本、同一提交重跑失败任务补推。已有更新版本时，重试仍受版本比较保护。

**历史运行的限制**　GitHub Actions 重跑沿用原提交的工作流。此保护仅覆盖已包含该逻辑的提交。不要直接重跑修复前的历史工作流来补发旧版本，以免旧逻辑覆盖 `latest`。

在仓库根目录用 Node 26 离线验证模拟发布与重试，无需凭据或访问远端。

```sh
node --test .github/scripts/*.test.cjs
```

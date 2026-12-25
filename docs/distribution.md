# 许可核对和分发清单

**公开分发待定。** 2026-12-25 核查 v2.3.3 基线及当前改动时，仓库和可见 Git 历史中没有本项目的根许可或权利人书面确认。README 原先指向的 `LICENSE` 不存在。现以 [NOTICE](../NOTICE) 保留上游原文，以[第三方清单](../THIRD-PARTY-LICENSES.md)随附依赖声明。没有为本项目选择许可证，也没有改变既有授权。以下清单可提交权利人核对，当前没有对外发送或获得签复。

## 已核实的来源

| 材料 | 核对结果 |
|---|---|
| 彩虹 DNS | [当前基准](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/LICENSE)与 [MCP 参考提交](https://github.com/netcccyun/dnsmgr/blob/e10581732cf6df4551dd7d2b8bb89225363ab239/LICENSE) 的 LICENSE 均为 MIT。版权行为 `Copyright (c) 2024 消失的彩虹海`。两份原文 SHA-256 均为 `d193ecfff87efa924367756763f391598bb83edeee3822ea12f0af4d8b8629bc`。 |
| 已标明来源的材料 | [mcp_schema.go](../server/internal/httpapi/mcp_schema.go) 明确注明沿用上游字段名和说明，[mcp_inputs.json](../server/internal/httpapi/mcp_inputs.json) 随二进制嵌入。其他表单、目录和兼容逻辑可由[功能对照](full-feature-comparison.md)追溯到参考位置，仅凭功能对应关系无法判断逐文件版权归属。 |
| Go 依赖 | [旧表格导入](../server/internal/httpapi/imports.go) 直接使用 `github.com/shakinm/xlsReader` 的 `cfb`、`xls`。v0.9.12 的 LICENSE 含 GNU GPL 第 3 版。`github.com/go-sql-driver/mysql` v1.10.1 的 LICENSE 为 MPL 2.0。两者全文随包保留。 |
| 前端材料 | [锁文件](../web/package-lock.json) 的非开发依赖、Tailwind CSS、图标和包内附带的第三方文本已列入清单。`victory-vendor` 的根许可取自[对应版本](https://github.com/FormidableLabs/victory/blob/v37.3.6/LICENSE.txt)。`react-remove-scroll-bar` 2.3.8 的 README 和包声明写明 MIT，源包缺少全文。已保留[同一项目后续补入的文本](https://github.com/theKashey/react-remove-scroll-bar/blob/40feef13e0eb9df430e0e425c5664de93dc2750b/LICENSE)，适用性待确认。 |

## 请权利人书面确认

- [ ] 明确本项目改写和新增部分的权属、署名、覆盖的提交范围、允许的分发渠道与许可文本，记录确认日期及依据。
- [ ] 复核 Go 与 React 移植代码、DNS 元数据、部署表单、MCP 描述、图标和其他素材的来源及保留要求。确认上述 npm 包补充声明适用的版本。
- [ ] 评估 GPL v3 依赖随可执行文件、内嵌前端和镜像分发时对整体授权、对应源码、构建安装材料和源码提供方式的要求。核对 MPL 2.0 覆盖文件和源码获取说明。确认可执行的供源安排或其他已获授权方案。
- [ ] 按实际发布镜像的摘要复核 Alpine、系统包、时区和 CA 数据的许可证与供源要求。此处的应用依赖清单不覆盖基础镜像的软件清单。
- [ ] 将获准的根许可、实际源码入口、版本和随包声明同步到 README、六套压缩包及两条镜像路径，再复核完整构建。当前流程仍维持原触发条件，自动校验不代表取得发布授权。

## 生成与核验

使用 Node 26、Go 1.26.6+，按仓库说明安装 web 依赖并完成前端构建，在 server 目录执行 `go mod download`。然后从根目录运行下列命令。

~~~sh
node .github/scripts/notices.cjs --check
node --test .github/scripts/*.test.cjs
~~~

更新依赖后，使用 `node .github/scripts/notices.cjs --write` 从本地模块缓存、已安装 npm 包及 [补充原文](licenses/) 重建。脚本收集许可、版权及通知文件并合并相同文本，保留按组件和路径查询的索引。它不能判断全部代码或素材的适用许可。检查新增、移除、改版及无独立许可文件的包后再提交清单。

[打包脚本](../.github/scripts/package.sh) 在 Linux、macOS、Windows 的 amd64 和 arm64 归档顶层逐字节核对两份声明。未来出现根 `LICENSE` 时同时打包。保留平铺结构以兼容在线更新器。在线更新器只替换二进制，请保留更新包中对应版本的随附文件。根 [Dockerfile](../Dockerfile) 和[发布镜像](../.github/docker/Dockerfile) 将两份声明安装到 `/usr/share/doc/dnsmgr/` 并检查非空。发布流程还会核对从两套 Linux 归档解出的声明。

如发现声明有误，保留已确认的版权信息，修正来源后重建并复核受影响的发布物。核对和生成均不需要发布凭据，不会触发推送或修改版本。

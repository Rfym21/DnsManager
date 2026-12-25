# DDNS 设备

路由器或 NAS 可用一份凭据更新一条已有的单值 A 或 AAAA 记录。支持 Cloudflare、阿里云、DNSPod、华为云、百度云和京东云。IPv4 和 IPv6 各需一份凭据。

## 启用与发放

1. 在所有 API 实例设置 `DDNS_ENABLED=true` 并重启。使用 HTTPS，关闭此路径的缓存，在代理和设备日志中隐藏整个查询串。不要在浏览器地址栏测试含凭据的 URL。
2. 直连时留空 `DDNS_TRUSTED_PROXIES`，不发送转发头。使用代理时填入可信末跳的 IP 或规范 CIDR，多项用英文逗号分隔。代理须将 `X-Forwarded-For` 覆盖为单个客户端 IP，去掉 `Forwarded`、`X-Real-IP`、`CF-Connecting-IP` 和 `True-Client-IP`。即使显式指定地址也会检查请求来源。无效的可信代理配置会关闭更新入口。
3. 用本人完整网页会话打开「自动化 → DDNS 设备」(`/ddns`)，选择域名和记录，填写设备名及 1–365 天有效期。发放、轮换和设备更新均要求持有人对目标记录同时有读取和更新权限。外部身份的有效期还受[身份源授权期限](identity-sources.md)约束。单域登录和 API 令牌不能管理设备。
4. 将仅展示一次的凭据保存在设备的凭据栏。数据库只保存摘要。页面提供的地址模板不含实际凭据。

## DuckDNS 兼容更新

设备发送 `GET /ddns/update`，无请求体，不带 `Authorization`。凭据只能通过查询参数提交，不能作为管理 API 令牌。每个参数最多出现一次。

| 参数 | 含义 |
| --- | --- |
| `domains` | 必填，绑定的单个完整主机名，例如 `nas.example.test` |
| `token` | 必填，设备凭据 |
| `ip` 或 `ipv6` | A 用公网 IPv4，AAAA 用公网 IPv6。两者均省略时使用请求来源地址，地址族必须匹配 |
| `verbose` | 可选，设为 `true` 时依次返回 `OK`、IPv4、IPv6 和 `UPDATED` 或 `NOCHANGE`，各占一行，未使用的地址行留空 |
| `clear` | 仅接受 `false`，不支持清空地址 |

成功默认返回 `OK`。地址未变时跳过写入。失败返回 `KO`，遇到 400 检查参数和转发头，403 检查凭据、授权与记录绑定，503 检查开关、代理配置和服务状态。每个设备每分钟最多 10 次，每个 API 实例对同一来源每分钟最多 60 次。遇到 429 按 `Retry-After` 等待 60 秒。

## 轮换、撤销与停用

管理接口为 `/api/v1/domains/{id}/ddns-tokens`。用 GET 列表，用 POST 发放，字段为 `label`、`record_id`、`hostname`、`type` 和 `expires_in_days`。仅本人能向 `/{device}/rotate` 提交 POST 和空对象以轮换有效凭据，旧值立即失效，到期时间不延长。本人或管理员可对 `/{device}` 发出 DELETE 撤销凭据。

记录删除后同名重建、凭据过期或撤权后请重新核对[记录授权](record-grants.md)并重新发放。将 `DDNS_ENABLED=false` 应用到所有 API 实例并重启，可暂停发放、轮换和更新。已有凭据仍可查询元数据和撤销，停用不会自动撤销。

## 隔离验证

先按 [README](../README.md#验证) 构建前端。在 `server/` 运行 `env -u TEST_DATABASE_DSN -u TEST_DATABASE_DSN_FILE go test -race -p 1 ./internal/httpapi -run '^TestDDNS'`，使用临时 SQLite 和模拟 DNS。在 `web/` 运行 `npm test -- src/pages/ddns.test.tsx`。

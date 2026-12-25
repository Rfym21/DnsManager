# 通行密钥（Passkey）

本地管理员和本地受限用户都可用设备的指纹、面容或 PIN 登录，账户权限保持不变。管理本人的密钥需要完整网页会话。外部身份、单域登录和 API 令牌无法管理通行密钥。

## 启用与使用

1. 保留能通过本地密码和已启用的动态口令登录的管理员。在所有 API 实例设置 `PASSKEY_ENABLED=true`，重启后用支持 WebAuthn 的新版浏览器访问。默认关闭。
2. `PUBLIC_URL` 必须与浏览器实际访问的 HTTPS 来源一致，含非默认端口，不含路径。RP ID 取该地址的主机名。仅本地开发可用 `http://localhost` 加端口，HTTP 下的 `127.0.0.1` 不适用。通过 `GET /api/v1/auth/login/passkey` 检查 `enabled`。
3. 登录后在「身份与权限 → 通行密钥」打开 `/passkeys`，选择「添加通行密钥」。输入设备名、当前本地密码和已启用的动态口令。按设备提示完成验证，每个账户最多保留 32 把密钥，失效条目也计入上限。
4. 退出后在登录页选择「使用通行密钥」。无需已有会话，仍须按站点和账户设置填写验证码、动态口令。注册和登录的挑战均为一次性，有效期两分钟，超时或失败后重新开始。

## 接口

下列路径以 `/api/v1` 为前缀。注册和登录的 `begin` 响应包含 `challenge_id` 与 `publicKey`。由浏览器调用 WebAuthn，向 `finish` 提交同一 `challenge_id` 和设备返回的 `credential`。管理写操作还须携带会话与 CSRF 令牌。

| 操作 | 方法和路径 | 输入 |
| --- | --- | --- |
| 查看本人设备 | `GET /passkeys` | 返回 `enabled` 与 `items` |
| 注册 | `POST /passkeys/register/begin`、`POST /passkeys/register/finish` | 开始时提交 `name`、`current_password` 和按需填写的 `code` |
| 登录 | `POST /auth/login/passkey/begin`、`POST /auth/login/passkey/finish` | 启用验证码时在开始步骤提交 `captcha_token` 与 `captcha_answer`，启用动态口令时在完成步骤附上 `code` |
| 撤销 | `POST /passkeys/{id}/revoke` | 提交 `current_password` 和按需填写的 `code` |

## 丢失设备、恢复与停用

- 用本地密码及已启用的动态口令登录，撤销丢失设备。撤销会结束这把密钥建立的会话，包括可能正在使用的会话。其他密钥和密码登录会话不受影响。Worker 复查提交身份时会拒绝关联已撤销密钥的排队写入。
- 修改或重置本地密码会使原通行密钥失效。站点来源改变时原密钥在新来源也不可用，请移除失效条目并重新注册。无法使用本地密码或 TOTP 时，按 [README 的恢复步骤](../README.md#升级与恢复) 在服务器本地恢复。CLI 恢复会撤销该账户的浏览器会话及 API 令牌，仅重置 TOTP 不会移除通行密钥。
- 设置 `PASSKEY_ENABLED=false` 并重启所有 API 实例可关闭注册和通行密钥登录。已登记密钥和现有会话不会自动清除。仍可用本地密码登录、查看和撤销密钥。

## 隔离验证

先按 [README](../README.md#验证) 构建前端。在 `server/` 运行 `env -u TEST_DATABASE_DSN -u TEST_DATABASE_DSN_FILE go test -race -p 1 ./internal/httpapi -run '^TestPasskey'`，使用临时 SQLite 与模拟认证器。在 `web/` 运行 `npm test -- src/pages/passkeys.test.tsx`。

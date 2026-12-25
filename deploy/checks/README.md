# 隔离验收

## 单容器和拆分进程

从仓库根目录构建源码镜像。两条验收命令只使用本地已有镜像，要求 Linux Docker Engine 和 Python 3。

~~~sh
docker build -t dnsmanager-single-check:local .
python3 deploy/checks/single-container.py --image dnsmanager-single-check:local
python3 deploy/checks/single-container.py --image dnsmanager-single-check:local --split
~~~

默认模式核实镜像命令为 `run`，空数据库自动迁移。拆分模式先在无网络容器中执行 `migrate`，再单独运行 `serve`。确认 API 提交的任务保持排队后才启动 `worker`。两个进程共享同一 SQLite 绝对路径和密钥。

每轮使用随机名称的临时数据卷、权限为 0600 的连接与安装令牌文件、非 root 进程及回环 Webhook。检查进程收到 SIGTERM 后正常退出、重启后密钥一致、登录态和历史任务可读，并重新发起一次通知确认 Worker 恢复。脚本退出时清理容器、卷和临时文件。

## 旧版归档恢复再升级

准备两个可信的本地可执行文件，均需支持所选数据库、加密归档、初始化及通知渠道接口。当前版本的结构号应高于旧版。脚本创建全新的临时目录，不接受现有数据库、归档、密钥或连接参数。用常规模式运行 Python 3，保留断言检查。

每条命令独立执行一次同引擎恢复。省略 `--engine` 时默认使用 SQLite。MySQL 和 PostgreSQL 需要可用的 Docker Engine 和本地镜像 `mysql:8.4`、`postgres:18`。脚本使用 `--pull=never`，启动带 `dnsmgr-archive-check=isolated` 标签的临时容器，只向 `127.0.0.1` 发布随机端口。

~~~sh
previous=/path/to/previous/dnsmgr
current=/path/to/current/dnsmgr
python3 deploy/checks/upgrade-archive.py --engine sqlite --previous "$previous" --current "$current"
python3 deploy/checks/upgrade-archive.py --engine mysql --previous "$previous" --current "$current"
python3 deploy/checks/upgrade-archive.py --engine postgres --previous "$previous" --current "$current"
~~~

每轮使用四个隔离库，分别用于准备原始数据、拒绝错误密钥、恢复旧版并升级、恢复新版。连接文件权限为 0600。脚本用旧版建立本地用户和未启用的通知渠道。服务完全停止后制作旧版归档，用独立的错误密钥校验拒绝路径，再用原版和正确密钥在空库预演、正式恢复。随后用当前版执行迁移，制作新版归档，在另一个空库重复预演与恢复。

三个引擎都核对结构号、用户数、对象数和升级前后的主密钥。两次预演后用户和对象数均应为零，正式恢复后各为一条。SQLite 另查外键和完整性。最终通过本地 HTTP 验证登录和原对象读取。脚本退出时清理临时目录及本轮创建的数据库容器和匿名卷。

# 隔离容器验收

从仓库根目录构建当前源码镜像，然后检查默认单容器模式：

```sh
docker build -t dnsmanager-single-check:local .
python3 deploy/checks/single-container.py --image dnsmanager-single-check:local
```

需要 Linux Docker Engine 和 Python 3。脚本仅启动带随机名称的测试容器、临时 SQLite 数据卷及本地 Webhook 服务，不使用生产数据库或真实通知渠道；结束时移除测试容器、卷与凭据文件。

验证覆盖默认 run 命令、空数据库自动迁移、非 root HTTP 服务、API 提交的异步通知任务、SIGTERM 正常退出、重启后数据库和主密钥保持一致。没有覆盖的真实 DNS、签发和部署协议由对应 Go 集成测试验证。

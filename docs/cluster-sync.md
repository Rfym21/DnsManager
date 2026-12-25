# Kubernetes 集群同步

在 `/cluster-sync` 管理策略。仅完整管理员会话可用，API 令牌和单域登录均不能管理策略。新建后只支持手动预览，后台扫描与 DNS 写入默认关闭。集群客户端只发送 GET，不创建或修改任何 Kubernetes 资源。

## 只读身份

为每个命名空间单独配置 ServiceAccount、Role 和 RoleBinding。以下示例使用 `apps`。不要复用证书部署身份，不要授予 Secrets、集群级权限或写权限。提供令牌前应先在集群检查实际 RBAC 授权，控制台不会对 Kubernetes 发起写权限探测。

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: dns-observer
  namespace: apps
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: dns-observer
  namespace: apps
rules:
  - apiGroups: ["networking.k8s.io"]
    resources: ["ingresses"]
    verbs: ["list"]
  - apiGroups: [""]
    resources: ["services"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: dns-observer
  namespace: apps
subjects:
  - kind: ServiceAccount
    name: dns-observer
    namespace: apps
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: dns-observer
```

使用可信的 HTTPS API 地址，可带端口。禁止 URL 路径、内联凭据、跳转和链路本地地址。内网地址可用，本机隧道需提供专用 CA。API 与 Worker 均需能直接访问集群，客户端不读取代理变量，不执行 kubeconfig 插件。填写令牌和可选 PEM CA，留空默认使用系统信任链。控制台不回显凭据。到期前点「轮换凭据」，未填写 CA 时保留原 CA。轮换后恢复手动预览。

## 从扫描到确认写入

1. 在「新建策略」选择已登记的托管区域。每条策略绑定一个集群地址、命名空间和域名后缀。`apps.example.test` 匹配自身和下级主机，跳过托管根域和通配符。保存后点「重新扫描」，到任务详情查看本轮结果。
2. 默认采用 Ingress 的 `status.loadBalancer.ingress`。IP 生成 A 或 AAAA，主机名生成 CNAME。仅在 Ingress 无地址、对应规则仅关联一个 LoadBalancer Service 且显式注解 `dnsmgr.io/use-service-address: "true"` 时，才允许使用该 Service 的负载均衡地址。启用该注解前应确认服务可直接对外访问。地址缺失时等待，多个不同的同类型地址、同名规则或混合 CNAME 提示冲突。
3. 「定时预览」和「受控同步」由 Worker 每 15 分钟重新全量列举，无需 watch 权限。断连、权限失败、分页不完整或关联服务不可读时整轮作废。重连后可立即手动重扫。单轮最多 20 页、4,000 个 Ingress、4,000 个匹配主机、500 个关联 Service。响应每次最多 4 MiB、整轮最多 16 MiB，读取集群限时 30 秒。
4. 先核对预览。成功扫描后 15 分钟内可启用受控同步。启用时会重新采集，待新扫描完成后点「生成 DNS 计划」。只有符合条件的新增或自有记录更新才会进入计划。每轮限一份计划，仍需到[计划页面](dns-plans-ui.md)勾选、确认。刷新页面不影响计划，重新扫描或切换模式会令旧计划失效。最近扫描和最近确认写入分别显示。
5. 试点仅放行 Cloudflare 和 DNSPod 默认线路、启用、无代理、单值的非根域 A、AAAA、CNAME，期望 TTL 为 600 秒。API 和 Worker 还应按操作分别设置 `DNS_PLAN_CREATE_ALLOW`、`DNS_PLAN_CHANGE_ALLOW`，集群方向为同一目标 `账户ID/域名ID>账户ID/域名ID`。该白名单也适用于同方向的其他 DNS 计划，放行前请一并核实。未放行时无法应用。只在模拟环境验证，未用真实域名或集群测试。

## 冲突和退出

- 将集群、命名空间、策略、Ingress UID、关联 Service UID 和最后确认的 DNS 记录一起登记。只有服务商回执和写后读取一致才确认归属。记录 ID、版本或内容改变，资源重建，其他策略已登记，发现同名 TXT、常见 ExternalDNS 标记或注解，均拒绝写入。无法识别所有第三方自行定义的所有权格式，应为不同控制器分配独立的域后缀。
- 人工记录即使同值也不接管。源消失时只列为「待复核」，没有删除动作。云端已有记录被移除时禁止自动重建。结果未知时先在任务中心核对。集群计划不支持反向删除。必要的人工纠正须先暂停策略，再按变更流程另行确认。
- 「暂停」阻止后续扫描和旧计划写入。已发出的请求不能撤销，若提示资源忙，请先在任务中心申请取消并核对在途结果。需要继续时切回手动预览并重扫。原管理员或域绑定失效时禁止继续执行。
- 「卸载」永久停用本策略并清除本地集群凭据，保留已有 DNS、归属和审计。另行撤销 Kubernetes 令牌及专用授权，遵守既有备份保管和销毁制度。新策略不会继承旧策略的所有权。

## 隔离验证

遵循仓库构建顺序，使用临时 SQLite 或专用测试库。在 `server/` 运行 `go test -race -p 1 ./internal/cluster ./internal/automation ./internal/httpapi -run TestCluster`，在 `web/` 运行 `npm test -- src/pages/cluster-sync.test.tsx`。测试使用 TLS 模拟集群和内存 DNS 账户。生命周期测试检查首次预览、重复事件、断连重列、资源替换、暂停和卸载，预期新增一次、更新一次、删除零次。

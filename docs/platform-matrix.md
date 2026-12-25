# 平台能力与验证矩阵

声明核对日期 2026-12-25 · v2.3.3-dev。由 `go run ./cmd/platform-evidence --write` 生成。参阅[证据口径与维护说明](platform-evidence.md)。

每行列出已声明的操作。同一行的操作共享验证证据，未验证表示该等级尚无登记依据。模拟环境中的写入不代表真实写入。

## DNS 解析（23）

| 平台 / 标识 | 声明操作 | 模拟测试 | 真实只读 | 真实写入 |
|---|---|---|---|---|
| 阿里云<br>`aliyun` | 验证账户、创建域名、ALIAS 记录、URL 转发、排序 | 未验证 | 未验证 | 未验证 |
| 阿里云<br>`aliyun` | 域名列表 | [TestAliyunSignatureAndDNSPodPagination](../server/internal/providers/dns/provider_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 阿里云<br>`aliyun` | 记录列表、读取记录、新增记录、修改记录、删除记录、启停记录、记录备注、变更日志、权重组、记录分组 | [TestAliDNSPodCRUDAndCapabilities](../server/internal/providers/dns/cloud_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 阿里云<br>`aliyun` | 快照分页完整性检查 | [TestZonePlanAdapterPages](../server/internal/zoneplan/collect_test.go)<br>2026-12-25 · v2.3.3-dev | 未验证 | 未验证 |
| 腾讯云<br>`dnspod` | 验证账户、创建域名、记录权重、URL 转发、排序 | 未验证 | 未验证 | 未验证 |
| 腾讯云<br>`dnspod` | 域名列表 | [TestAliyunSignatureAndDNSPodPagination](../server/internal/providers/dns/provider_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 腾讯云<br>`dnspod` | 记录列表、读取记录、新增记录、修改记录、删除记录、启停记录、记录备注、变更日志、记录分组、域名别名 | [TestAliDNSPodCRUDAndCapabilities](../server/internal/providers/dns/cloud_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 腾讯云<br>`dnspod` | 快照分页完整性检查 | [TestZonePlanAdapterPages](../server/internal/zoneplan/collect_test.go)<br>2026-12-25 · v2.3.3-dev | 未验证 | 未验证 |
| 华为云<br>`huawei` | 验证账户、创建域名、启停记录、记录备注、记录权重、排序 | 未验证 | 未验证 | 未验证 |
| 华为云<br>`huawei` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录 | [TestCloudRESTProtocols](../server/internal/providers/dns/cloud_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 百度云<br>`baidu`<br>客户端分页 | 验证账户、创建域名、记录备注 | 未验证 | 未验证 | 未验证 |
| 百度云<br>`baidu`<br>客户端分页 | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录 | [TestCloudRESTProtocols](../server/internal/providers/dns/cloud_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 西部数码<br>`west` | 验证账户 | 未验证 | 未验证 | 未验证 |
| 西部数码<br>`west` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录、启停记录 | [TestFormProviderProtocols](../server/internal/providers/dns/other_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 火山引擎<br>`huoshan` | 验证账户、创建域名、记录备注、记录权重 | 未验证 | 未验证 | 未验证 |
| 火山引擎<br>`huoshan` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录、启停记录 | [TestVolcJDProtocols](../server/internal/providers/dns/cloud_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 京东云<br>`jdcloud` | 验证账户、创建域名、记录权重、URL 转发 | 未验证 | 未验证 | 未验证 |
| 京东云<br>`jdcloud` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录、启停记录 | [TestVolcJDProtocols](../server/internal/providers/dns/cloud_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| DNSLA<br>`dnsla` | 验证账户、创建域名、记录权重、URL 转发 | 未验证 | 未验证 | 未验证 |
| DNSLA<br>`dnsla` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录、启停记录 | [TestRESTProviderProtocols](../server/internal/providers/dns/other_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 青云<br>`qingcloud` | 验证账户、记录权重 | 未验证 | 未验证 | 未验证 |
| 青云<br>`qingcloud` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录、启停记录 | [TestQingcloudGroupProtocol](../server/internal/providers/dns/other_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 宝塔域名<br>`bt` | 验证账户、创建域名、记录权重 | 未验证 | 未验证 | 未验证 |
| 宝塔域名<br>`bt` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录、启停记录、记录备注 | [TestBTGoEdgeTechnitiumProtocols](../server/internal/providers/dns/other_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Cloudflare<br>`cloudflare` | 验证账户、读取记录、创建域名、排序 | 未验证 | 未验证 | 未验证 |
| Cloudflare<br>`cloudflare` | 域名列表 | [TestCloudflareDomainPaginationLimit](../server/internal/providers/dns/provider_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Cloudflare<br>`cloudflare` | 记录列表、新增记录、修改记录、删除记录、启停记录、记录备注 | [TestCloudflareCRUDAndPauseRoot](../server/internal/providers/dns/provider_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Cloudflare<br>`cloudflare` | 快照分页完整性检查 | [TestZonePlanAdapterPages](../server/internal/zoneplan/collect_test.go)<br>2026-12-25 · v2.3.3-dev | 未验证 | 未验证 |
| AWS Route 53<br>`aws`<br>客户端分页 | 验证账户、记录列表、创建域名 | 未验证 | 未验证 | 未验证 |
| AWS Route 53<br>`aws`<br>客户端分页 | 域名列表、修改记录 | [TestRoute53MarkerAndSiblingWrite](../server/internal/providers/dns/provider_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| AWS Route 53<br>`aws`<br>客户端分页 | 读取记录、新增记录、删除记录 | [TestRoute53CRUDProtocol](../server/internal/providers/dns/provider_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| NameSilo<br>`namesilo`<br>客户端分页 | 验证账户 | 未验证 | 未验证 | 未验证 |
| NameSilo<br>`namesilo`<br>客户端分页 | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录 | [TestFormProviderProtocols](../server/internal/providers/dns/other_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| HE DNS<br>`henet`<br>客户端分页 | 验证账户、ALIAS 记录 | 未验证 | 未验证 | 未验证 |
| HE DNS<br>`henet`<br>客户端分页 | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录 | [TestHENativeSessionHTMLProtocol](../server/internal/providers/dns/other_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Spaceship<br>`spaceship` | 验证账户、ALIAS 记录、URL 转发 | 未验证 | 未验证 | 未验证 |
| Spaceship<br>`spaceship` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录 | [TestRESTProviderProtocols](../server/internal/providers/dns/other_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| PowerDNS<br>`powerdns`<br>客户端分页 | 验证账户、域名列表、记录列表、创建域名、ALIAS 记录 | 未验证 | 未验证 | 未验证 |
| PowerDNS<br>`powerdns`<br>客户端分页 | 读取记录、新增记录、修改记录、删除记录、启停记录、记录备注 | [TestPowerDNSCRUDAndStatuses](../server/internal/providers/dns/provider_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Technitium<br>`technitium`<br>客户端分页 | 验证账户、创建域名 | 未验证 | 未验证 | 未验证 |
| Technitium<br>`technitium`<br>客户端分页 | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录、启停记录、记录备注 | [TestBTGoEdgeTechnitiumProtocols](../server/internal/providers/dns/other_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 阿里云ESA<br>`aliyunesa` | 验证账户、记录备注 | 未验证 | 未验证 | 未验证 |
| 阿里云ESA<br>`aliyunesa` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录 | [TestEdgeRPCProtocols](../server/internal/providers/dns/cloud_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 腾讯云EO<br>`tencenteo` | 验证账户、记录权重、排序 | 未验证 | 未验证 | 未验证 |
| 腾讯云EO<br>`tencenteo` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录、启停记录 | [TestEdgeRPCProtocols](../server/internal/providers/dns/cloud_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 同系统对接<br>`dnsmgr` | 验证账户、记录备注、记录权重、URL 转发 | 未验证 | 未验证 | 未验证 |
| 同系统对接<br>`dnsmgr` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录、启停记录 | [TestFormProviderProtocols](../server/internal/providers/dns/other_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| GoEdge智能DNS<br>`goedge` | 验证账户、创建域名、记录权重 | 未验证 | 未验证 | 未验证 |
| GoEdge智能DNS<br>`goedge` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录、启停记录、记录备注 | [TestBTGoEdgeTechnitiumProtocols](../server/internal/providers/dns/other_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Dynadot<br>`dynadot`<br>全域共享 TTL · 客户端分页 · 声明类型 A / AAAA / CNAME / MX / TXT / SRV / REDIRECT_URL / FORWARD_URL | 验证账户、域名列表、记录列表、读取记录、新增记录、修改记录、删除记录、URL 转发 | [TestDynadotDomainAndRecordRoundTrip](../server/internal/providers/dns/dynadot_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `dynv6` | 验证账户 | 未验证 | 未验证 | 未验证 |
| `dynv6` | 域名列表、记录列表、读取记录、新增记录、修改记录、删除记录 | [TestRESTProviderProtocols](../server/internal/providers/dns/other_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |

## 证书部署（51）

| 平台 / 标识 | 声明操作 | 模拟测试 | 真实只读 | 真实写入 |
|---|---|---|---|---|
| 宝塔面板<br>`btpanel` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 宝塔面板<br>`btpanel` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 宝塔Win极速版<br>`btwin` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 宝塔Win极速版<br>`btwin` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Kangle用户<br>`kangle` | 校验配置 | 未验证 | 未验证 | 未验证 |
| Kangle用户<br>`kangle` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Kangle管理员<br>`kangleadmin` | 校验配置 | 未验证 | 未验证 | 未验证 |
| Kangle管理员<br>`kangleadmin` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 雷池WAF<br>`safeline` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 雷池WAF<br>`safeline` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 堡塔云WAF<br>`btwaf` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 堡塔云WAF<br>`btwaf` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Cdnfly<br>`cdnfly` | 校验配置 | 未验证 | 未验证 | 未验证 |
| Cdnfly<br>`cdnfly` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| LeCDN<br>`lecdn` | 校验配置 | 未验证 | 未验证 | 未验证 |
| LeCDN<br>`lecdn` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| GoEdge<br>`goedge` | 校验配置 | 未验证 | 未验证 | 未验证 |
| GoEdge<br>`goedge` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 南墙WAF<br>`uusec` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 南墙WAF<br>`uusec` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 1Panel<br>`opanel` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 1Panel<br>`opanel` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| MW面板<br>`mwpanel` | 校验配置 | 未验证 | 未验证 | 未验证 |
| MW面板<br>`mwpanel` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| AcePanel<br>`acepanel` | 校验配置 | 未验证 | 未验证 | 未验证 |
| AcePanel<br>`acepanel` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 耗子面板<br>`ratpanel` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 耗子面板<br>`ratpanel` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 小皮面板<br>`xp` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 小皮面板<br>`xp` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| AMH面板<br>`amh` | 校验配置 | 未验证 | 未验证 | 未验证 |
| AMH面板<br>`amh` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| CloudPanel<br>`cloudpanel` | 校验配置 | 未验证 | 未验证 | 未验证 |
| CloudPanel<br>`cloudpanel` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| DirectAdmin<br>`directadmin` | 校验配置 | 未验证 | 未验证 | 未验证 |
| DirectAdmin<br>`directadmin` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 群晖面板<br>`synology` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 群晖面板<br>`synology` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Lucky<br>`lucky` | 校验配置 | 未验证 | 未验证 | 未验证 |
| Lucky<br>`lucky` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 飞牛OS<br>`fnos` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 飞牛OS<br>`fnos` | 部署证书 | [TestFnOSDeploymentWireInventoryStdinAndServiceSequence](../server/internal/providers/deploy/protocol_files_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Nginx Proxy Manager<br>`nginxproxymanager` | 校验配置 | 未验证 | 未验证 | 未验证 |
| Nginx Proxy Manager<br>`nginxproxymanager` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Proxmox VE<br>`proxmox` | 校验配置 | 未验证 | 未验证 | 未验证 |
| Proxmox VE<br>`proxmox` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| K8S<br>`k8s` | 校验配置 | 未验证 | 未验证 | 未验证 |
| K8S<br>`k8s` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 阿里云<br>`aliyun` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 阿里云<br>`aliyun` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 腾讯云<br>`tencent` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 腾讯云<br>`tencent` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 华为云<br>`huawei` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 华为云<br>`huawei` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| UCloud<br>`ucloud` | 校验配置 | 未验证 | 未验证 | 未验证 |
| UCloud<br>`ucloud` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 七牛云<br>`qiniu` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 七牛云<br>`qiniu` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 多吉云<br>`doge` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 多吉云<br>`doge` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| AxisNow<br>`axisnow` | 校验配置 | 未验证 | 未验证 | 未验证 |
| AxisNow<br>`axisnow` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 又拍云<br>`upyun` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 又拍云<br>`upyun` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 百度云<br>`baidu` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 百度云<br>`baidu` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 金山云<br>`ksyun` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 金山云<br>`ksyun` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 火山引擎<br>`huoshan` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 火山引擎<br>`huoshan` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 西部数码<br>`west` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 西部数码<br>`west` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 网宿科技<br>`wangsu` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 网宿科技<br>`wangsu` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 白山云<br>`baishan` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 白山云<br>`baishan` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 天翼云<br>`ctyun` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 天翼云<br>`ctyun` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 括彩云<br>`kuocai` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 括彩云<br>`kuocai` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 全栈云<br>`qzyun` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 全栈云<br>`qzyun` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 雨云<br>`rainyun` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 雨云<br>`rainyun` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| uniCloud<br>`unicloud` | 校验配置 | 未验证 | 未验证 | 未验证 |
| uniCloud<br>`unicloud` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| AWS<br>`aws` | 校验配置 | 未验证 | 未验证 | 未验证 |
| AWS<br>`aws` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Gcore<br>`gcore` | 校验配置 | 未验证 | 未验证 | 未验证 |
| Gcore<br>`gcore` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| Cachefly<br>`cachefly` | 校验配置 | 未验证 | 未验证 | 未验证 |
| Cachefly<br>`cachefly` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| SSH服务器<br>`ssh` | 校验配置 | 未验证 | 未验证 | 未验证 |
| SSH服务器<br>`ssh` | 部署证书 | [TestSSHDeploymentWireWritesPermissionsAndReloadOutcome](../server/internal/providers/deploy/protocol_files_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| FTP服务器<br>`ftp` | 校验配置 | 未验证 | 未验证 | 未验证 |
| FTP服务器<br>`ftp` | 部署证书 | [TestFTPDeploymentWireTemporaryUploadRenameAndLostReceipt](../server/internal/providers/deploy/protocol_files_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| S3存储<br>`s3storage` | 校验配置 | 未验证 | 未验证 | 未验证 |
| S3存储<br>`s3storage` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| 复制到本机<br>`local` | 校验配置 | 未验证 | 未验证 | 未验证 |
| 复制到本机<br>`local` | 部署证书 | [TestLocalDeploymentConfinementAndPFX](../server/internal/providers/deploy/provider_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| SamWaf 证书夹<br>`samwaf` | 校验配置 | 未验证 | 未验证 | 未验证 |
| SamWaf 证书夹<br>`samwaf` | 部署证书 | [TestDeploymentHTTPProtocolMatrix](../server/internal/providers/deploy/protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |

## MCP 工具（28）

| 平台 / 标识 | 声明操作 | 模拟测试 | 真实只读 | 真实写入 |
|---|---|---|---|---|
| `get_overview`<br>工具作用域 dns:read | stat | 未验证 | 未验证 | 未验证 |
| `list_provider_types`<br>工具作用域 admin | query | [TestMCPOrderDefaultsAndActions](../server/internal/httpapi/mcp_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `operation_log_query`<br>工具作用域 admin | list | 未验证 | 未验证 | 未验证 |
| `dns_account_query`<br>工具作用域 admin | get、list | 未验证 | 未验证 | 未验证 |
| `dns_account_manage`<br>工具作用域 admin | add、del、verify | 未验证 | 未验证 | 未验证 |
| `dns_account_manage`<br>工具作用域 admin | edit | [TestMCPAccountEditsAndLegacyListFilters](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `domain_query`<br>工具作用域 dns:read | aliases、categories、get、list、quickinfo、remote_list | 未验证 | 未验证 | 未验证 |
| `domain_query`<br>工具作用域 dns:read | info | [TestMCPAccountEditsAndLegacyListFilters](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `domain_manage`<br>工具作用域 admin | add、batch_set_notice | [TestMCPGlobalQuotaAndDomainCreation](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `domain_manage`<br>工具作用域 admin | alias_add、alias_delete、batch_add、batch_del、del、refresh_expire、set_category、update_date | 未验证 | 未验证 | 未验证 |
| `domain_manage`<br>工具作用域 admin | batch_remark | [TestMCPToolAccessAndDispatch](../server/internal/httpapi/mcp_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `domain_manage`<br>工具作用域 admin | edit | [TestMCPAccountEditsAndLegacyListFilters](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `domain_category_manage`<br>工具作用域 admin | add、del、edit | 未验证 | 未验证 | 未验证 |
| `record_query`<br>工具作用域 dns:read | check、get、groups、log、subdomain | 未验证 | 未验证 | 未验证 |
| `record_query`<br>工具作用域 dns:read | list | [TestMCPToolAccessAndDispatch](../server/internal/httpapi/mcp_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `record_query`<br>工具作用域 dns:read | weight_list | [TestMCPWeightsValidationAndPartialFailure](../server/internal/httpapi/mcp_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `record_manage`<br>工具作用域 dns:write | add | [TestMCPToolAccessAndDispatch](../server/internal/httpapi/mcp_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `record_manage`<br>工具作用域 dns:write | batch、batch_add、batch_edit、delete、edit_by_name、set_group、set_remark、set_status、update、weight_status | 未验证 | 未验证 | 未验证 |
| `record_manage`<br>工具作用域 dns:write | weight_update | [TestMCPWeightsValidationAndPartialFailure](../server/internal/httpapi/mcp_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `cf_hostname_query`<br>工具作用域 admin | dcv_uuid、fallback_get、list、txt_targets | 未验证 | 未验证 | 未验证 |
| `cf_hostname_manage`<br>工具作用域 admin | add、batch_delete、delete、fallback_delete、fallback_set、refresh、update | 未验证 | 未验证 | 未验证 |
| `cf_hostname_manage`<br>工具作用域 admin | batch_add、batch_update | [TestMCPCloudflareHostnameBatchArguments](../server/internal/httpapi/mcp_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `cf_tunnel_query`<br>工具作用域 admin | cidr_routes、hostname_routes、list、public_hostnames、token | 未验证 | 未验证 | 未验证 |
| `cf_tunnel_manage`<br>工具作用域 admin | add、cidr_add、cidr_delete、delete、hostname_route_add、hostname_route_delete | 未验证 | 未验证 | 未验证 |
| `cf_tunnel_manage`<br>工具作用域 admin | public_hostname_delete、public_hostname_save | [TestMCPCloudflareIngressPathAndDNSOwnership](../server/internal/httpapi/mcp_protocol_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `cert_account_query`<br>工具作用域 admin | deploy_accounts、get、jobs、list、show_log | 未验证 | 未验证 | 未验证 |
| `cert_account_manage`<br>工具作用域 admin | add、edit | [TestMCPAccountEditsAndLegacyListFilters](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `cert_account_manage`<br>工具作用域 admin | del、deploy_account_add、deploy_account_del、deploy_account_edit、deploy_account_test、pause、resume、test | 未验证 | 未验证 | 未验证 |
| `cert_order_query`<br>工具作用域 admin | get、show_log | [TestMCPCertificateExportsReplacementAndProcessLogs](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `cert_order_query`<br>工具作用域 admin | jobs | 未验证 | 未验证 | 未验证 |
| `cert_order_query`<br>工具作用域 admin | list | [TestMCPAccountEditsAndLegacyListFilters](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `cert_order_manage`<br>工具作用域 admin | add、batch、reset、set_auto | [TestMCPOrderDefaultsAndActions](../server/internal/httpapi/mcp_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `cert_order_manage`<br>工具作用域 admin | cancel、del、execute、pause、process、renew、resume、revoke | 未验证 | 未验证 | 未验证 |
| `cert_order_manage`<br>工具作用域 admin | edit | [TestMCPCertificateExportsReplacementAndProcessLogs](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `cert_deploy_query`<br>工具作用域 admin | deploy_accounts、get、jobs、show_log | 未验证 | 未验证 | 未验证 |
| `cert_deploy_query`<br>工具作用域 admin | list | [TestMCPAccountEditsAndLegacyListFilters](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `cert_deploy_manage`<br>工具作用域 admin | add、edit | [TestMCPAccountEditsAndLegacyListFilters](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `cert_deploy_manage`<br>工具作用域 admin | batch、del、deploy_account_add、deploy_account_del、deploy_account_edit、deploy_account_test、execute、pause、process、reset、resume、set_active、test | 未验证 | 未验证 | 未验证 |
| `cert_cname_query`<br>工具作用域 admin | get、jobs、list、show_log | 未验证 | 未验证 | 未验证 |
| `cert_cname_manage`<br>工具作用域 admin | add、check、del、edit、pause、resume、test | 未验证 | 未验证 | 未验证 |
| `dmonitor_query`<br>工具作用域 admin | get、jobs、list、show_log | 未验证 | 未验证 | 未验证 |
| `dmonitor_query`<br>工具作用域 admin | info、logs、overview | [TestMCPMonitorStatisticsHistoryAndCleanup](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `dmonitor_manage`<br>工具作用域 admin | add、edit | [TestMCPLegacyTasksAndPartialEdits](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `dmonitor_manage`<br>工具作用域 admin | batch、del、execute、pause、resume、set_active、test | 未验证 | 未验证 | 未验证 |
| `dmonitor_manage`<br>工具作用域 admin | clean_logs | [TestMCPMonitorStatisticsHistoryAndCleanup](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `optimizeip_query`<br>工具作用域 admin | api_balance | [TestMCPGlobalQuotaAndDomainCreation](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `optimizeip_query`<br>工具作用域 admin | get、jobs、show_log | 未验证 | 未验证 | 未验证 |
| `optimizeip_query`<br>工具作用域 admin | list | [TestMCPAccountEditsAndLegacyListFilters](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `optimizeip_manage`<br>工具作用域 admin | add、edit | [TestMCPLegacyTasksAndPartialEdits](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `optimizeip_manage`<br>工具作用域 admin | del、execute、pause、quota、resume、run、set_active、test | 未验证 | 未验证 | 未验证 |
| `schedule_query`<br>工具作用域 admin | get、jobs、list、show_log | 未验证 | 未验证 | 未验证 |
| `schedule_manage`<br>工具作用域 admin | add、edit | [TestMCPLegacyTasksAndPartialEdits](../server/internal/httpapi/mcp_parity_test.go)<br>2026-12-25 · v2.3.3 | 未验证 | 未验证 |
| `schedule_manage`<br>工具作用域 admin | batch、del、execute、pause、preview、resume、set_active | 未验证 | 未验证 | 未验证 |

import {lazy, type ComponentType} from 'react';
import {
  Activity, ArrowRightLeft, Boxes, CalendarClock, ChartPie, Cloud, Cog, DatabaseBackup, Download,
  FileKey2, Fingerprint, Folder, GitBranch, Globe, KeyRound, LayoutDashboard, Link2, ListChecks,
  ListTree, Network, Router, SearchCheck, Send, Server, Shield, ShieldCheck, SquareUserRound,
  Unplug, Users, Workflow, Clock3, type LucideIcon,
} from 'lucide-react';
import type {Session} from './types';

interface PageLink {
  to:string;
  label:string;
  icon:LucideIcon;
  admin?:boolean;
  page?:ComponentType;
}

// The sidebar, keyboard picker and route guard share the same access rules.
export const navigation:{group:string;items:PageLink[]}[]=[
  {group:'概览',items:[
    {to:'/',label:'总览',icon:LayoutDashboard},
    {to:'/jobs',label:'任务中心',icon:ListChecks},
    {to:'/platform-evidence',label:'平台能力',icon:SearchCheck,admin:true,page:lazy(()=>import('../pages/platform-evidence'))},
  ]},
  {group:'DNS',items:[
    {to:'/domains',label:'域名',icon:Globe},
    {to:'/accounts',label:'平台账户',icon:Cloud,admin:true},
    {to:'/objects/categories',label:'域名分类',icon:Folder,admin:true},
    {to:'/objects/aliases',label:'域名别名',icon:Link2,admin:true},
    {to:'/tools',label:'批量工具',icon:Boxes},
    {to:'/cloudflare',label:'Cloudflare 增强',icon:Network,admin:true},
    {to:'/domain-assets',label:'资产与成本',icon:ChartPie,admin:true,page:lazy(()=>import('../pages/assets'))},
  ]},
  {group:'解析变更',items:[
    {to:'/dns-plans',label:'跨云对照',icon:ArrowRightLeft,page:lazy(()=>import('../pages/dns-plans'))},
    {to:'/snapshots',label:'历史快照',icon:DatabaseBackup,page:lazy(()=>import('../pages/snapshots'))},
    {to:'/topology',label:'解析拓扑',icon:GitBranch,page:lazy(()=>import('../pages/topology'))},
  ]},
  {group:'自动化',items:[
    {to:'/objects/monitors',label:'监控容灾',icon:Activity,admin:true},
    {to:'/objects/schedules',label:'定时切换',icon:CalendarClock,admin:true},
    {to:'/objects/optimizations',label:'优选 IP',icon:ArrowRightLeft,admin:true},
    {to:'/ddns',label:'DDNS 设备',icon:Router,page:lazy(()=>import('../pages/ddns'))},
    {to:'/cluster-sync',label:'集群同步',icon:Unplug,admin:true,page:lazy(()=>import('../pages/cluster-sync'))},
  ]},
  {group:'证书',items:[
    {to:'/objects/certificates',label:'证书订单',icon:FileKey2,admin:true},
    {to:'/objects/issuer_accounts',label:'签发账户',icon:KeyRound,admin:true},
    {to:'/objects/deployments',label:'部署任务',icon:Server,admin:true},
    {to:'/certificate-checks',label:'上线核验',icon:ShieldCheck,admin:true,page:lazy(()=>import('../pages/certificate-checks'))},
    {to:'/certificate-workflows',label:'证书工作流',icon:Workflow,admin:true,page:lazy(()=>import('../pages/certificate-workflows'))},
    {to:'/objects/deploy_accounts',label:'部署账户',icon:Cloud,admin:true},
    {to:'/objects/delegations',label:'DNS 委托',icon:Network,admin:true},
  ]},
  {group:'身份与权限',items:[
    {to:'/users',label:'用户与权限',icon:Users,admin:true},
    {to:'/record-grants',label:'记录授权',icon:ListTree,admin:true,page:lazy(()=>import('../pages/record-grants'))},
    {to:'/identity-sources',label:'身份源',icon:SquareUserRound,admin:true,page:lazy(()=>import('../pages/identity-sources'))},
    {to:'/security',label:'账户安全',icon:Shield},
    {to:'/passkeys',label:'通行密钥',icon:Fingerprint,page:lazy(()=>import('../pages/passkeys'))},
    {to:'/tokens',label:'API 凭据',icon:KeyRound},
  ]},
  {group:'管理',items:[
    {to:'/objects/notification_channels',label:'通知渠道',icon:Send,admin:true},
    {to:'/audit',label:'审计日志',icon:Clock3},
    {to:'/objects/proxy_profiles',label:'代理配置',icon:Network,admin:true},
    {to:'/settings',label:'系统设置',icon:Cog,admin:true},
    {to:'/system/update',label:'在线更新',icon:Download,admin:true},
  ]},
];

export const allPages=navigation.flatMap(group=>group.items);

export function canVisit(session:Session|null, item:PageLink) {
  if(!session)return false;
  if(session.domain_id||session.user.role==='domain')return ['/domains','/audit'].includes(item.to);
  return !item.admin||session.user.role==='admin';
}

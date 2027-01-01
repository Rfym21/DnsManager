import {useRef,useState} from 'react';
import {useQuery} from '@tanstack/react-query';
import {ArrowRight,ChevronDown,Download,Globe,Layers,Network,RefreshCw,Server} from 'lucide-react';
import {Link,useSearchParams} from 'react-router-dom';
import {Badge,Button,Drawer,EmptyState,ErrorState,Field,InlinePending,PageHeader,Pagination} from '../components/ui';
import {api,formatTime,queryString} from '../lib/api';
import {useAuth} from '../lib/context';
import type {Schemas} from '../generated/contracts';
import './topology.css';

type Edge=Schemas['TopologyEdge'];
type Graph=Schemas['TopologyResponse'];
type Filter={domain_id:string;account_id:string;ip:string;search:string};
type Impact={target:string;account:string};
const pageSize=20;
const emptyFilter:Filter={domain_id:'',account_id:'',ip:'',search:''};
const sourceLabel:Record<string,string>={manual:'手动采集',scheduled:'定期采集',plan:'计划采集',verify:'写后核对',history:'历史采集'};

function useTopologyPage(params:Record<string,string|number>){
  const path='/topology'+queryString({...params,page_size:pageSize});
  return useQuery({queryKey:['topology',path],queryFn:({signal})=>api<Graph>(path,{signal,cache:'no-store'}),gcTime:0,staleTime:0,retry:false});
}

function recordURL(edge:Edge){
  const name=edge.name===edge.zone?'@':edge.name.endsWith('.'+edge.zone)?edge.name.slice(0,-(edge.zone.length+1)):edge.name;
  return '/domains/'+encodeURIComponent(edge.domain_id)+queryString({search:name,type:edge.type});
}

function EdgeLabels({edge}:{edge:Edge}){
  return <div className="toolbar-group">
    {!edge.enabled&&<Badge>已暂停</Badge>}
    {edge.proxied&&<Badge tone="warning">代理 · 源站未知</Badge>}
    {edge.wildcard&&<Badge>通配符</Badge>}
    {edge.cycle&&<Badge tone="error">循环别名</Badge>}
    {edge.shared&&<Badge tone="warning">共享 IP</Badge>}
  </div>;
}

function Evidence({edge}:{edge:Edge}){
  return <small>{edge.provider} · {edge.account_id} · {edge.line||'默认线路'} · {sourceLabel[edge.source]??edge.source} · {formatTime(edge.captured_at)}</small>;
}

function ImpactDrawer({impact,close}:{impact:Impact;close:()=>void}){
  const [page,setPage]=useState(1);
  const query=useTopologyPage({page,reverse:impact.target,account_id:impact.account});
  const items=query.data?.items??[];
  return <Drawer open onClose={close} title="受影响记录" description="反向追溯启用的直接引用和同账户别名链。共享地址涵盖全部可见账户。">
    {query.isFetching?<InlinePending>正在查询引用</InlinePending>:query.error?<ErrorState error={query.error} retry={()=>query.refetch()}/>:<>
      <h3 className="mono">{impact.target}</h3>
      {!items.length&&<EmptyState title="没有可见的引用"/>}
      {items.map((edge,i)=><article className="topology-impact" key={i}>
        <strong className="mono">{edge.name}</strong>
        <div><span className="record-type">{edge.type}</span> <span className="mono">{edge.target}</span></div>
        <EdgeLabels edge={edge}/><Evidence edge={edge}/>
        <Link to={recordURL(edge)}>查看记录</Link>
      </article>)}
      <Pagination page={page} pageSize={pageSize} total={query.data?.pagination?.total} onPage={setPage} resetDrawer/>
    </>}
  </Drawer>;
}

function GraphEdge({edge,onInspect,list}:{edge:Edge;onInspect:(impact:Impact)=>void;list:boolean}){
  const owner=<button className="topology-node" aria-label={'反查 '+edge.name} onClick={()=>onInspect({target:edge.name,account:edge.account_id})}><Globe aria-hidden size={16}/><span className="mono">{edge.name}</span></button>;
  const target=<button className="topology-node" aria-label={'反查 '+edge.target} disabled={!edge.enabled} onClick={()=>onInspect({target:edge.target,account:edge.type==='CNAME'?edge.account_id:''})}><Network aria-hidden size={16}/><span className="mono">{edge.target}</span></button>;
  const hosts=!edge.proxied&&edge.hosts?.length?<div className="topology-hosts"><Server aria-hidden size={16}/><span>{edge.hosts.join('、')}</span></div>:null;
  const open=<Link to={recordURL(edge)}>查看记录</Link>;
  if(list)return <article className="topology-list-row">
    <div>{owner}<span className="record-type">{edge.type}</span>{target}{hosts}</div>
    <div><Evidence edge={edge}/><EdgeLabels edge={edge}/>{open}</div>
  </article>;
  return <article className="topology-edge">
    <div className="topology-path">{owner}<span className="topology-connector">{edge.type}<ArrowRight size={16} aria-hidden/></span>{target}{hosts}</div>
    <div className="topology-facts"><Evidence edge={edge}/><EdgeLabels edge={edge}/>{open}</div>
  </article>;
}

function Results({rows,list}:{rows:Edge[];list:boolean}){
  const [impact,setImpact]=useState<Impact>();
  const groups=new Map<string,Edge[]>();
  for(const row of rows){
    const group=groups.get(row.domain_id)??[];
    group.push(row);
    groups.set(row.domain_id,group);
  }
  return <>
    {Array.from(groups,([key,group])=><details open key={key} className="topology-zone">
      <summary><ChevronDown aria-hidden size={16}/><strong className="mono">{group[0].zone}</strong> <small>{group[0].provider} · {group[0].account_id} · 本页 {group.length} 条</small></summary>
      {group.map((edge,i)=><GraphEdge key={i} edge={edge} onInspect={setImpact} list={list}/>)}
    </details>)}
    {impact&&<ImpactDrawer impact={impact} close={()=>setImpact(undefined)}/>}
  </>;
}

function TopologyBrowser({domainID}:{domainID:string}){
  const [filter,setFilter]=useState({...emptyFilter,domain_id:domainID});
  const [draft,setDraft]=useState(filter);
  const [list,setList]=useState(false);
  const [page,setPage]=useState(1);
  const startRef=useRef<HTMLElement>(null);
  const query=useTopologyPage({...filter,page});
  const result=!query.isFetching&&!query.isError?query.data:undefined;
  const domains=result?.domains??[];
  const accounts=new Map(domains.map(d=>[d.account_id,d.provider]));
  const rows=result?.items??[];
  function apply(next:Filter){setPage(1);setDraft(next);setFilter(next);}
  async function download(){
    // Never serialize stale rows. A fresh authenticated read is required even
    // if the user has just loaded the page being exported.
    const refreshed=await query.refetch({throwOnError:true}).catch(()=>undefined);
    if(!refreshed?.isSuccess||!refreshed.data.items?.length)return;
    const url=URL.createObjectURL(new Blob([JSON.stringify(refreshed.data.items,null,2)],{type:'application/json'}));
    const link=document.createElement('a');link.href=url;link.download='dns-topology-'+page+'.json';link.click();
    setTimeout(URL.revokeObjectURL.bind(URL,url),1000);
  }
  return <div className="topology-page">
    <PageHeader title="DNS 拓扑" description="从各域的最新完整快照读取 A、AAAA 和 CNAME。选择主机名或目标可反查引用。代理记录只展示配置值。" action={<Button pending={query.isFetching} onClick={()=>query.refetch()}><RefreshCw size={15}/>刷新</Button>}/>
    <form className="card topology-filter" onSubmit={e=>{e.preventDefault();apply(draft);}}>
      <Field label="账户" showSelection><select value={draft.account_id} onChange={e=>setDraft({...draft,account_id:e.target.value,domain_id:''})}>
        <option value="">全部账户</option>{Array.from(accounts,([id,provider])=><option key={id} value={id}>{provider} · {id}</option>)}
      </select></Field>
      <Field label="域名" showSelection><select value={draft.domain_id} onChange={e=>setDraft({...draft,domain_id:e.target.value})}>
        <option value="">全部域名</option>{domains.filter(d=>!draft.account_id||d.account_id===draft.account_id).map(d=><option key={d.id} value={d.id}>{d.name} · {d.provider} · {d.account_id}</option>)}
      </select></Field>
      <Field label="主机或目标"><input type="search" value={draft.search} onChange={e=>setDraft({...draft,search:e.target.value})} placeholder="名称包含…"/></Field>
      <Field label="IP 地址"><input value={draft.ip} onChange={e=>setDraft({...draft,ip:e.target.value})} placeholder="IPv4 或 IPv6"/></Field>
      <div className="toolbar-group"><Button type="submit" variant="primary">查询</Button><Button onClick={()=>apply(emptyFilter)}>重置</Button></div>
    </form>
    <div className="toolbar">
      <div className="toolbar-group" role="group" aria-label="浏览方式">
        <Button aria-pressed={!list} variant={list?'secondary':'primary'} onClick={()=>setList(false)}><Network size={16}/>拓扑</Button>
        <Button aria-pressed={list} variant={list?'primary':'secondary'} onClick={()=>setList(true)}><Layers size={16}/>列表</Button>
      </div>
      <Button onClick={download} disabled={!rows.length}><Download size={16}/>导出当前页</Button>
    </div>
    <section className="topology-results" aria-label="拓扑结果" aria-busy={query.isFetching} tabIndex={-1} ref={startRef}>
      {query.isFetching?<InlinePending>正在读取完整快照</InlinePending>:query.error?<ErrorState error={query.error} retry={()=>query.refetch()}/>:<>
        {rows.length?<Results rows={rows} list={list}/>:<EmptyState title="没有匹配的解析关系" description="检查筛选条件或为有整域读取权限的域名采集完整快照。" action={<Link to={'/snapshots'+queryString({domainId:domains.find(d=>d.id===filter.domain_id)?.id})}>查看快照</Link>}/>}
        <Pagination page={page} total={result?.pagination?.total} pageSize={pageSize} onPage={setPage} startRef={startRef}/>
      </>}
    </section>
  </div>;
}

export default function Topology(){
  const {session,loading}=useAuth();
  const [params]=useSearchParams();
  if(loading)return <InlinePending/>;
  if(!session||session.domain_id)return <EmptyState title="单域登录无法查看拓扑"/>;
  const domainID=params.get('domainId')??'';
  return <TopologyBrowser key={session.user.id+':'+domainID} domainID={domainID}/>;
}

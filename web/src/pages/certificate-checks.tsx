import {useRef,useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {Link,useSearchParams} from 'react-router-dom';
import {RefreshCw,Settings2,ShieldCheck} from 'lucide-react';
import {toast} from 'sonner';
import {Badge,Button,Drawer,EmptyState,ErrorState,Field,InlinePending,PageHeader,Pagination} from '../components/ui';
import type {Schemas} from '../generated/contracts';
import {api,apiOperation,formatTime,queryString} from '../lib/api';
import {useAuth} from '../lib/context';
import type {List,ResourceObject} from '../lib/types';
import './certificate-checks.css';

type CheckView=Schemas['DeploymentCheckView'];
type Policy=Schemas['CertificateCheckPolicy'];
type Evidence=NonNullable<CheckView['history']>[number];
const receiptLabels:Record<string,string>={confirmed:'平台已确认',pending:'等待人工核对',missing:'暂无成功回执',outdated:'历史回执已过时',legacy:'旧版回执'};
const checkLabels:Record<string,string>={disabled:'未启用',waiting:'等待核验',queued:'排队或核验中',propagating:'等待传播',passed:'核验通过',mismatch:'叶证书不符',invalid:'证书或地址无效',unreachable:'端点不可达',stale:'已过时',failed:'任务失败',cancelled:'已取消',wrong_host:'主机名不符',invalid_time:'不在有效期内',untrusted_chain:'证书链不可信',dns_error:'域名解析失败',handshake_failed:'TLS 握手失败',timeout:'连接超时',blocked:'非公网或本机地址',too_many_addresses:'解析地址超过 16 个'};
const tone=(status:string)=>['passed','confirmed'].includes(status)?'success':['waiting','disabled','missing','cancelled'].includes(status)?'neutral':['propagating','queued','pending','legacy','outdated','stale'].includes(status)?'warning':'error';
const time=(timestamp?:string|null)=>formatTime(timestamp??undefined);


function Status({value}:{value:string}){
 return <Badge tone={tone(value)}>{checkLabels[value]??receiptLabels[value]??value}</Badge>;
}

function Endpoints({result}:{result:Evidence}){
 if(!result.endpoints?.length)return <p>尚未取得端点握手结果。</p>;
 return <div className="table-scroll"><table className="responsive-table"><thead><tr><th>端点</th><th>核验结果</th><th>证书到期</th><th>实际 SHA-256 摘要</th></tr></thead>
  <tbody>{result.endpoints.map((endpoint,index)=><tr key={index}>
   <td className="row-title"><code>{endpoint.address}</code></td><td data-label="核验结果"><Status value={endpoint.status}/></td><td data-label="证书到期">{time(endpoint.not_after)}</td>
   <td className="check-digests" data-label="SHA-256">{endpoint.fingerprint?<><span className="sub">叶证书</span> <code>{endpoint.fingerprint}</code><br/><span className="sub">证书链</span> <code>{endpoint.chain??'—'}</code></>:'—'}</td>
  </tr>)}</tbody>
 </table></div>;
}

function PolicyEditor({view,close}:{view:CheckView;close:()=>void}){
 const client=useQueryClient();
 const [enabled,setEnabled]=useState(view.enabled);
 const [host,setHost]=useState(view.host);
 const [sni,setSni]=useState(view.sni===view.host?'':view.sni??'');
 const [port,setPort]=useState(String(view.port));
 const [mode,setMode]=useState<Policy['mode']>(view.mode==='cdn'?'cdn':'strict');
 const [grace,setGrace]=useState(String(view.grace_minutes));
 const [addresses,setAddresses]=useState(view.addresses?.join('\n')??'');
 const save=useMutation({mutationFn:(json:Policy)=>apiOperation('put_api_v1_deployments_id_checks',{params:{id:view.deployment_id},json}),onSuccess:next=>{
  client.setQueryData(['certificate-checks',view.deployment_id],next);
  toast.success(next.enabled?'核验策略已保存':'已停用此目标的核验和告警');close();
 }});
 return <Drawer open onClose={close} title="核验设置" description="仅影响此部署目标的 TLS 核验，保留原部署回执、续签和部署计划。">
  <form onSubmit={event=>{event.preventDefault();save.mutate({version:view.version,enabled,host:host.trim(),sni:sni.trim(),mode,port:Number(port),grace_minutes:Number(grace),addresses:addresses.split(/[\s,，]+/).filter(Boolean)});}}>
   <label className="check-field"><input type="checkbox" checked={enabled} onChange={e=>setEnabled(e.target.checked)}/>启用上线核验</label>
   <p className="check-hint">保存后从下一次部署确认开始自动核验。已有回执可以手动重查。</p>
   <fieldset disabled={!enabled} className="field-set">
    <Field label="核验域名" help="输入证书覆盖的具体主机名。通配符证书也要指定实际主机。"><input required value={host} onChange={e=>setHost(e.target.value)} placeholder="www.example.test"/></Field>
    <div className="field-row">
     <Field label="SNI" help="留空使用核验域名。"><input value={sni} onChange={e=>setSni(e.target.value)} placeholder={host}/></Field>
     <Field label="TLS 端口"><input required type="number" min={1} max={65535} value={port} onChange={e=>setPort(e.target.value)}/></Field>
    </div>
    <Field label="固定连接地址" help="可选，最多 16 个公网 IP，每行一个。留空时逐次解析域名并核验全部地址。"><textarea value={addresses} rows={3} onChange={e=>setAddresses(e.target.value)}/></Field>
    <Field label="核验模式" help="两种模式均验证主机名、有效期和信任链。托管 CDN 可使用平台提供的其他叶证书。"><select value={mode} onChange={e=>setMode(e.target.value==='cdn'?'cdn':'strict')}><option value="strict">严格 · 额外比对叶证书指纹</option><option value="cdn">托管 CDN · 不比对指纹</option></select></Field>
    <Field label="传播宽限（分钟）" help="从部署确认起计算。宽限期内自动重查，设为 0 即首次失败时告警。"><input required type="number" min={0} max={1440} value={grace} onChange={e=>setGrace(e.target.value)}/></Field>
   </fieldset>
   {save.error&&<ErrorState inline error={save.error}/>}
   <div className="toolbar-group"><Button type="submit" variant="primary" pending={save.isPending}>保存设置</Button><Button onClick={close}>取消</Button></div>
  </form>
 </Drawer>;
}

function TargetChecks({id}:{id:string}){
 const [editing,setEditing]=useState<CheckView>();
 const query=useQuery({queryKey:['certificate-checks',id],queryFn:({signal})=>apiOperation('get_api_v1_deployments_id_checks',{params:{id},signal}),retry:false,gcTime:0,
  refetchInterval:q=>['queued','propagating'].includes(q.state.data?.status??'')?5000:false});
 const recheck=useMutation({mutationFn:(v:CheckView)=>apiOperation('post_api_v1_deployments_id_checks',{params:{id},json:{version:v.version,receipt_id:v.receipt_id}}),
  onSuccess:()=>{toast.success('已安排只读核验');return query.refetch();}});
 const v=query.data;
 if(query.error)return <ErrorState error={query.error} retry={()=>query.refetch()}/>;
 if(!v)return <InlinePending>正在读取核验信息</InlinePending>;
 const canCheck=v.enabled&&v.active&&!!v.receipt_id&&['confirmed','legacy'].includes(v.receipt_status)&&!['queued','stale'].includes(v.status);
 return <>
  <div className="card-header">
   <div className="toolbar-group"><Button pending={query.isFetching} onClick={()=>query.refetch()}><RefreshCw size={16}/>刷新</Button><Button onClick={()=>setEditing(v)}><Settings2 size={16}/>核验设置</Button></div>
   <Button variant="primary" pending={recheck.isPending} disabled={!canCheck} onClick={()=>recheck.mutate(v)}><ShieldCheck size={16}/>仅重查证书</Button>
  </div>
  {recheck.error&&<ErrorState inline error={recheck.error}/>}
  <div className="check-summary">
   <section className="card"><div className="card-header"><h2>部署回执</h2><Status value={v.receipt_status}/></div>
    <p>平台确认时间 {time(v.receipt_at)}</p>
    {v.receipt_id&&<p>部署任务 {v.receipt_id.startsWith('legacy-')?'旧版无任务编号':<Link to={'/jobs/'+v.receipt_id}>{v.receipt_id}</Link>}</p>}
    {v.receipt_status==='pending'&&<p>请在任务中心核对平台写入结果。线上证书无法替代平台回执。</p>}
    {v.expected_fingerprint&&<p>预期叶证书 SHA-256 <code>{v.expected_fingerprint}</code></p>}
    {v.expected_chain&&<p>预期证书链 SHA-256 <code>{v.expected_chain}</code></p>}
   </section>
   <section className="card"><div className="card-header"><h2>线上证书</h2><Status value={v.status}/></div>
    {!v.enabled?<p>此目标尚未启用核验。打开核验设置后，可指定域名、端口与传播宽限。</p>:<>
     <p><strong>{v.host}:{v.port}</strong> SNI {v.sni||v.host}</p>
     <p>{v.mode==='cdn'?'托管 CDN · 验证主机名、有效期和信任链，不比对指纹。':'严格模式 · 验证主机名、有效期、信任链和叶证书指纹。'}</p>
     <p>最近核验 {time(v.checked_at)} {v.job_id&&<Link to={'/jobs/'+v.job_id}>查看核验任务</Link>}</p>
     {v.grace_until&&<p>宽限截止 {time(v.grace_until)}</p>}
     {v.next_run_at&&<p>下次检查 {time(v.next_run_at)}</p>}
     {!v.active&&<p>部署目标已停用，暂停核验。</p>}
     {v.status==='stale'&&v.active&&<p>证书或目标已变更，请等待与当前配置匹配的新回执。</p>}
     {v.status==='waiting'&&canCheck&&<p>可立即重查此回执，或等待下次部署确认后自动核验。</p>}
    </>}
   </section>
  </div>
  <section className="card"><h2>端点观察值</h2><Endpoints result={v}/></section>
  {!!v.history?.length&&<section className="card"><h2>历史核验</h2>{v.history.map(item=><details key={item.check_id}>
   <summary>{time(item.receipt_at)} · {item.receipt_id} · {checkLabels[item.status]??item.status}</summary>
   <p>最近核验 {time(item.checked_at)}</p><p>预期叶证书 <code>{item.expected_fingerprint}</code></p>
   <Endpoints result={item}/>
  </details>)}</section>}
  {editing&&<PolicyEditor view={editing} close={()=>setEditing(undefined)}/>}
 </>;
}

function DeploymentSelector(){
 const [params,setParams]=useSearchParams();
 const startRef=useRef<HTMLDivElement>(null);
 const requested=params.get('deployment_id')??'';
 const page=Math.max(1,Number(params.get('page'))||1);
 const size=50;
 const list=useQuery({queryKey:['certificate-check-targets',page],queryFn:({signal})=>api<List<ResourceObject>>('/objects/deployments'+queryString({page,page_size:size}),{signal}),retry:false,gcTime:0});
 const items=list.data?.items??[];
 const outside=!!requested&&!!list.data&&!items.some(item=>item.id===requested);
 const single=useQuery({queryKey:['certificate-check-target',requested],enabled:outside,queryFn:({signal})=>api<ResourceObject>('/objects/deployments/'+encodeURIComponent(requested),{signal}),retry:false,gcTime:0});
 const selected=requested||items[0]?.id;
 const targets=outside&&single.data?[single.data,...items]:items;
 const options=targets.map(({id,name,data})=>({id,label:[name,data?.provider].filter(Boolean).join(' · ')||id}));
 const total=list.data?.pagination?.total;
 const notice=list.error?<ErrorState error={list.error} retry={()=>list.refetch()}/>:
  !list.data?<InlinePending>正在读取部署目标</InlinePending>:
  !selected?<EmptyState title="暂无部署目标" description="先创建部署任务，再按目标启用证书核验。" action={<Link to="/objects/deployments">管理部署任务</Link>}/>:null;
 return <>
  <div className="check-targets" role="group" aria-label="选择部署目标" ref={startRef} tabIndex={-1}>
   {notice??<>
    <Field label="部署目标" showSelection><select value={selected} onChange={e=>setParams({deployment_id:e.target.value,page:String(page)})}>
     {outside&&!single.data&&<option value={requested}>{requested}</option>}
     {options.map(({id,label})=><option key={id} value={id}>{options.some(other=>other.id!==id&&other.label===label)?label+' · '+id:label}</option>)}
    </select></Field>
    {(total??0)>size&&<Pagination startRef={startRef} page={page} total={total} pageSize={size} onPage={n=>setParams({page:String(n)})}/>}
   </>}
  </div>
  {!notice&&(outside&&single.error?<ErrorState error={single.error} retry={()=>single.refetch()}/>:<TargetChecks key={selected} id={selected}/>)}
 </>;
}

export default function CertificateChecks(){
 const {session}=useAuth();
 if(session?.user.role!=='admin'||session.domain_id)return <EmptyState title="需要完整的管理员权限"/>;
 return <div className="certificate-checks">
  <PageHeader title="证书上线核验" description="核对部署后的 TLS 端点。重查不会重新部署或续签。" action={<Link to="/objects/deployments">管理部署任务</Link>}/>
  <DeploymentSelector/>
 </div>;
}

import {useMemo,useRef,useState,type FormEvent} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {Link,useNavigate,useSearchParams} from 'react-router-dom';
import {Plus,RefreshCw,ScanSearch} from 'lucide-react';
import {toast} from 'sonner';
import {api,apiOperation,formatTime} from '../lib/api';
import {useAuth} from '../lib/context';
import {planLink} from '../lib/dns-plans';
import type {Account,Domain,List} from '../lib/types';
import type {Schemas} from '../generated/contracts';
import {Badge,Button,Confirm,Drawer,EmptyState,ErrorState,Field,LoadingBoundary,PageHeader,Pagination} from '../components/ui';
import './cluster-sync.css';

type Policy=Schemas['ClusterPolicy'];
type Diff=Schemas['ClusterDiff'];
type Mode=Policy['mode'];
const modeLabels:Record<Mode,string>={preview:'手动预览',watch:'定时预览',enabled:'受控同步',paused:'已暂停',retired:'已卸载'};
const confirmLabels:Record<Mode,string>={preview:'确认切回',watch:'确认开启',enabled:'确认启用',paused:'确认暂停',retired:'确认卸载'};
const modeHelp:Record<Mode,string>={
 preview:'关闭周期扫描和 DNS 计划。重新扫描后可查看差异。',
 watch:'每 15 分钟全量扫描一次。只展示差异，不能生成 DNS 计划。',
 enabled:'立即重新扫描，此后每 15 分钟扫描一次。你可以为新增和自有记录的更新生成 DNS 计划，必须另行确认才会写入。',
 paused:'停止扫描，已排队的旧策略不能继续写入。保留 DNS 记录和所有权。',
 retired:'永久清除本地集群凭据并停用策略，保留 DNS 记录和所有权。请另外在集群中撤销只读令牌。此操作无法撤销。',
};
const kindLabels:Record<Diff['kind'],string>={create:'可新增',update:'可更新',conflict:'冲突',review:'待复核',waiting:'等待就绪',same:'已同步'};
const tone={create:'neutral',update:'warning',conflict:'error',review:'warning',waiting:'neutral',same:'success'};
const scanning=(p:Policy)=>['running','queued','retry'].includes(p.job_state);

function useClusterTargets(user:string,enabled:boolean){
 const domains=useQuery({queryKey:['cluster-sync',user,'domains'],enabled,gcTime:0,queryFn:({signal})=>api<List<Domain>>('/domains',{signal})});
 const accounts=useQuery({queryKey:['cluster-sync',user,'accounts'],enabled,gcTime:0,queryFn:({signal})=>api<List<Account>>('/accounts',{signal})});
 const items=useMemo(()=>{
  const names=new Map(accounts.data?.items.map(a=>[a.id,a.name]));
  return domains.data?.items.map(d=>{
   const account=names.get(d.account_id);
   const owner=account?account+'（'+d.account_id+'）':d.account_id;
   const zone=d.ascii_name||d.name;
   const name=d.name===zone?zone:d.name+'（'+zone+'）';
   const label=[name,d.provider,owner,d.provider_domain_id&&'区域 '+d.provider_domain_id].filter(Boolean).join(' · ');
   return {id:d.id,zone,label};
  })??[];
 },[accounts.data,domains.data]);
 return {items,pending:domains.isPending,error:domains.error??accounts.error};
}

type Targets=ReturnType<typeof useClusterTargets>;
function policyDomain(p:Policy,targets:Targets){
 const target=targets.items.find(t=>t.id===p.domain_id&&t.zone===p.zone);
 return (target?.label??p.zone)+' · 域名 ID '+p.domain_id;
}

function PolicyScope({policy:p,targets}:{policy:Policy;targets:Targets}){
 return <span className="cluster-scope">
  <span>策略 ID <code>{p.id}</code></span>
  <span>集群 {p.endpoint}</span>
  <span>命名空间 <code>{p.namespace}</code></span>
  <span>托管域名 {policyDomain(p,targets)}</span>
  <span>允许的后缀 {p.suffix}</span>
 </span>;
}

export default function ClusterSyncPage(){
 const {session,loading}=useAuth();
 if(loading)return <LoadingBoundary pending><div/></LoadingBoundary>;
 if(session?.user.role!=='admin'||session.domain_id)return <EmptyState title="需要管理员权限" description="请使用完整管理员会话管理集群同步。"/>;
 return <ClusterPolicies key={session.user.id} user={session.user.id}/>;
}

function ClusterPolicies({user}:{user:string}){
 const client=useQueryClient();
 const [params,setParams]=useSearchParams();
 const [edit,setEdit]=useState<Policy|null>();
 const list=useQuery({queryKey:['cluster-sync',user,'list'],gcTime:0,queryFn:({signal})=>apiOperation('get_api_v1_cluster_sync_policies',{params:{},signal})});
 const items=list.data?.items??[];
 const selected=items.find(p=>p.id===params.get('id'))?.id||items.find(p=>p.mode!=='retired')?.id||items[0]?.id;
 const targets=useClusterTargets(user,edit===null||(!!selected&&!list.error));
 const details=useQuery({queryKey:['cluster-sync',user,'policy',selected],enabled:!!selected&&!list.error,gcTime:0,
  queryFn:({signal})=>apiOperation('get_api_v1_cluster_sync_policies_id',{params:{id:selected!},signal}),
  refetchInterval:q=>{
   const p=q.state.data?.policy;
   if(!p||q.state.error)return false;
   if(scanning(p)||p.next_run_at&&!p.scan_id&&!p.last_error)return 2500;
   return p.next_run_at?30000:false;
  },
 });
 const reload=()=>client.invalidateQueries({queryKey:['cluster-sync',user]});
 return <div className="cluster-sync">
  <PageHeader title="集群同步" description="只读采集 Kubernetes Ingress 和关联 Service。先核对差异，再通过 DNS 计划确认变更。" action={<>
   <Button pending={list.isFetching||details.isFetching} onClick={()=>void reload()}><RefreshCw size={16}/>刷新</Button>
   <Button variant="primary" onClick={()=>setEdit(null)}><Plus size={16}/>新建策略</Button>
  </>}/>
  <LoadingBoundary pending={list.isPending} error={list.error} retry={()=>void reload()}>
   {list.data&&!list.error&&(items.length?<>
    <div className="toolbar"><select aria-label="选择集群策略" value={selected??''} onChange={e=>setParams({id:e.target.value})}>
     {items.map(p=><option value={p.id} key={p.id}>{p.name} · {p.namespace} · {p.suffix} · {modeLabels[p.mode]} · {p.id}</option>)}
    </select></div>
    <LoadingBoundary pending={details.isPending} error={details.error} retry={()=>void reload()}>
     {details.data&&!details.error&&<PolicyPanel key={selected} policy={details.data.policy} targets={targets} rows={details.data.items} rotate={setEdit} reload={reload}/>}
    </LoadingBoundary>
   </>:<section className="card"><h2>从一个命名空间开始</h2>
    <ol className="cluster-steps"><li>创建独立的只读服务账号，授予列出 Ingress 和读取关联 Service 的权限。</li><li>选择托管域名并限定后缀。新策略仅在手动扫描时读取数据。</li><li>核对冲突清单。启用受控同步后，可为符合条件的记录生成计划。</li></ol>
    <p>已有的人工记录不会被接管。资源消失只会生成复核建议，停用或卸载策略会保留现有解析。</p>
   </section>)}
  </LoadingBoundary>
  {edit!==undefined&&<CredentialsForm targets={targets} policy={edit} close={()=>setEdit(undefined)} saved={p=>{setEdit(undefined);setParams({id:p.id});void reload();}}/>}
 </div>;
}

function CredentialsForm({targets,policy,close,saved}:{targets:Targets;policy:Policy|null;close:()=>void;saved:(p:Policy)=>void}){
 const [pending,setPending]=useState(false);
 const [error,setError]=useState<unknown>();
 const [domain,setDomain]=useState('');
 const [suffix,setSuffix]=useState('');
 async function submit(event:FormEvent<HTMLFormElement>){
  event.preventDefault();if(pending)return;
  const form=new FormData(event.currentTarget);
  const field=(key:string)=>String(form.get(key)??'').trim();
  const credentials={token:field('token'),ca_pem:field('ca_pem')};
  // Do not hold credentials in React Query variables or the query cache.
  setPending(true);setError(undefined);
  try{
   const result=policy?
    await apiOperation('post_api_v1_cluster_sync_policies_id_credentials',{params:{id:policy.id},json:{...credentials,version:policy.version}}):
    await apiOperation('post_api_v1_cluster_sync_policies',{params:{},json:{...credentials,name:field('name'),endpoint:field('endpoint'),namespace:field('namespace'),domain_id:domain,suffix:suffix.trim()}});
   toast.success('已保存为手动预览');saved(result.policy);
  }catch(e){setError(e);setPending(false);}
 }
 return <Drawer open title={policy?'轮换集群凭据':'新建集群策略'} onClose={()=>{if(!pending)close();}} description={policy?'更新后将关闭周期扫描和计划，旧策略立即失效。':'一个策略绑定一个命名空间和一个 DNS 托管区域。保存不会连接集群。'}
  footer={<><Button disabled={pending} onClick={close}>取消</Button><Button variant="primary" pending={pending} form="cluster-credentials" type="submit">保存为手动预览</Button></>}>
  <form id="cluster-credentials" onSubmit={submit} autoComplete="off">
   {policy?<p className="cluster-target"><strong>{policy.name}</strong><PolicyScope policy={policy} targets={targets}/></p>:<>
    <Field label="策略名称"><input name="name" required maxLength={64} placeholder="例如，应用入口"/></Field>
    <Field label="API 地址" help="使用 HTTPS，不带路径、查询参数或凭据。"><input name="endpoint" type="url" required maxLength={512} placeholder="https://api.example.test:6443"/></Field>
    <Field label="命名空间"><input name="namespace" maxLength={63} required placeholder="apps"/></Field>
    {!!targets.error&&<ErrorState inline error={targets.error}/>}
    <Field label="托管域名" showSelection help="同名域名请核对 DNS 账户和区域标识。"><select value={domain} required onChange={e=>{
     const id=e.target.value;setDomain(id);setSuffix(targets.items.find(d=>d.id===id)?.zone??'');
    }}><option value="">{targets.pending?'正在读取域名…':'请选择域名'}</option>
     {targets.items.map(d=><option key={d.id} value={d.id}>{d.label}</option>)}
    </select></Field>
    <Field label="允许的域名后缀" help="只匹配该名称和它的子域。托管根域和通配符会跳过。"><input required value={suffix} onChange={e=>setSuffix(e.target.value)} placeholder="apps.example.test"/></Field>
   </>}
   <Field label="只读令牌" help="使用独立 ServiceAccount，只需本命名空间的 ingresses.list 和 services.get。"><input type="password" autoComplete="off" name="token" maxLength={16384} required/></Field>
   <Field label="CA 证书（PEM，可选）" help={policy?'留空沿用原证书。':'留空使用系统信任链。请勿填写私钥。'}><textarea spellCheck={false} rows={4} name="ca_pem" maxLength={65536}/></Field>
   {!!error&&<ErrorState inline error={error}/>}
  </form>
 </Drawer>;
}

function PolicyPanel({policy:p,targets,rows,rotate,reload}:{policy:Policy;targets:Targets;rows:Diff[];rotate:(p:Policy)=>void;reload:()=>Promise<void>}){
 const navigate=useNavigate();
 const [confirm,setConfirm]=useState<{mode:Mode;version:number}>();
 const action=useMutation({mutationFn:async (request:{mode:Mode;version:number}|'scan'|'plan')=>{
  if(request==='plan'){
   const result=await apiOperation('post_api_v1_cluster_sync_policies_id_plan',{params:{id:p.id},json:{version:p.version,scan_id:p.scan_id}});
   void navigate(planLink(result.plan_id));return;
  }
  if(request==='scan')await apiOperation('post_api_v1_cluster_sync_policies_id_scan',{params:{id:p.id},json:{version:p.version}});
  else await apiOperation('post_api_v1_cluster_sync_policies_id_mode',{params:{id:p.id},json:request});
 },onSuccess:()=>{setConfirm(undefined);void reload();},onError:()=>void reload()});
 const canScan=p.mode!=='paused'&&p.mode!=='retired';
 const busy=action.isPending||scanning(p);
 const eligible=rows.filter(row=>row.kind==='create'||row.kind==='update').length;
 const ask=(mode:Mode)=>{action.reset();setConfirm({mode,version:p.version});};
 return <>
  <section className="card" aria-label="策略范围">
   <div className="card-header"><h2>{p.name}</h2><Badge tone={p.mode==='enabled'?'success':'neutral'}>{modeLabels[p.mode]}</Badge></div>
   <dl className="definition">
    <dt>策略 ID</dt><dd><code>{p.id}</code></dd>
    <dt>集群与命名空间</dt><dd>{p.endpoint} · <code>{p.namespace}</code></dd>
    <dt>托管域名</dt><dd>{policyDomain(p,targets)}</dd>
    <dt>域名后缀</dt><dd>{p.suffix} · <Link to={'/domains/'+encodeURIComponent(p.domain_id)}>查看 {p.zone} 的解析</Link></dd>
    <dt>最近扫描</dt><dd>{formatTime(p.last_scan_at)} {p.job_id&&<Link to={'/jobs/'+p.job_id}>{scanning(p)?'正在扫描…':'查看任务'}</Link>}</dd>
    <dt>最近确认写入</dt><dd>{formatTime(p.last_sync_at)} {p.last_sync_plan_id&&<Link to={planLink(p.last_sync_plan_id)}>查看已写入的计划</Link>}</dd>
    {p.next_run_at&&<><dt>下次扫描</dt><dd>{formatTime(p.next_run_at)}</dd></>}
   </dl>
   {p.last_error&&<p role="alert">{p.last_error}</p>}
   <div className="toolbar-group cluster-actions">
    {canScan&&<Button disabled={busy} onClick={()=>action.mutate('scan')}><ScanSearch size={16}/>重新扫描</Button>}
    {p.mode==='enabled'&&(p.plan_id?<Link to={planLink(p.plan_id)}>查看 DNS 计划</Link>:<Button variant="primary" disabled={busy||!p.scan_id||!eligible} onClick={()=>action.mutate('plan')}>生成 DNS 计划</Button>)}
    {canScan&&p.mode!=='enabled'&&<Button disabled={busy||!p.scan_id} onClick={()=>ask('enabled')}>启用受控同步</Button>}
    {p.mode==='preview'&&<Button disabled={busy} onClick={()=>ask('watch')}>开启定时预览</Button>}
    {p.mode!=='preview'&&p.mode!=='retired'&&<Button disabled={action.isPending} onClick={()=>ask('preview')}>切回手动预览</Button>}
    {canScan&&<Button disabled={action.isPending} onClick={()=>ask('paused')}>暂停</Button>}
    {p.mode!=='retired'&&<><Button disabled={action.isPending} onClick={()=>rotate(p)}>轮换凭据</Button><Button disabled={action.isPending} variant="danger" onClick={()=>ask('retired')}>卸载</Button></>}
   </div>
   {!!action.error&&!confirm&&<ErrorState inline error={action.error}/>}
   <p>{p.mode==='retired'?'凭据已清除。请在集群内撤销令牌，现有 DNS 和所有权已保留。':p.mode==='paused'?'已停止扫描和写入，恢复时请先切回手动预览。':'成功扫描后 15 分钟内可操作。重扫或切换模式会使旧计划失效。'}</p>
   {p.mode==='enabled'&&<p>每 15 分钟重新扫描。生成计划后仍需确认，写入受服务商和账户白名单限制。</p>}
  </section>
  {canScan&&<DifferenceTable rows={rows} complete={!!p.scan_id} busy={scanning(p)}/>}
  <Confirm open={!!confirm} onClose={()=>{if(!action.isPending){setConfirm(undefined);action.reset();}}} title={confirm?'将「'+p.name+'」切换为'+modeLabels[confirm.mode]+'？':''}
   description={confirm&&<><PolicyScope policy={p} targets={targets}/>{modeHelp[confirm.mode]} 旧扫描和未执行的计划将失效。</>}
   confirmLabel={confirm&&confirmLabels[confirm.mode]} danger={confirm?.mode==='retired'} pending={action.isPending} error={action.error}
   onConfirm={()=>{if(confirm)action.mutate(confirm);}}/>
 </>;
}

function DifferenceTable({rows,complete,busy}:{rows:Diff[];complete:boolean;busy:boolean}){
 const startRef=useRef<HTMLElement>(null);
 const [kind,setKind]=useState('');
 const [page,setPage]=useState(1);
 const filtered=kind?rows.filter(row=>row.kind===kind):rows;
 const current=Math.min(page,Math.max(1,Math.ceil(filtered.length/25)));
 return <section ref={startRef} tabIndex={-1} className="cluster-results" aria-label="扫描结果">
  <div className="toolbar"><h2>记录差异</h2>
   <select aria-label="筛选差异" value={kind} onChange={e=>{setKind(e.target.value);setPage(1);}}>
    <option value="">全部记录组（{rows.length}）</option>{Object.entries(kindLabels).map(([value,label])=><option key={value} value={value}>{label}（{rows.filter(row=>row.kind===value).length}）</option>)}
   </select>
  </div>
  <div className="table-card">{filtered.length?<>
   <div className="table-scroll" role="region" tabIndex={0} aria-label="集群和 DNS 差异"><table className="responsive-table"><thead><tr><th>主机与类型</th><th>Ingress 与 UID</th><th>期望值</th><th>云端值</th><th>状态与说明</th></tr></thead>
    <tbody>{filtered.slice((current-1)*25,current*25).map(row=><tr key={row.name+'/'+row.type}>
     <td className="row-title">{row.name}<span className="cell-secondary">{row.type||'—'}</span></td><td data-label="Ingress / UID">{row.ingress}<span className="cell-secondary">{row.uid}</span></td>
     <td data-label="期望值">{row.desired?.join('、')||'—'}</td><td data-label="云端值">{row.current?.join('、')||'—'}</td>
     <td data-label="状态与说明"><Badge tone={tone[row.kind]}>{kindLabels[row.kind]}</Badge><span className="cell-secondary">{row.reason}</span></td>
    </tr>)}</tbody>
   </table></div>
   {filtered.length>25&&<Pagination startRef={startRef} page={current} pageSize={25} total={filtered.length} onPage={setPage}/>}
  </>:<EmptyState title={busy?'正在读取集群和 DNS':!complete?'尚无完整扫描结果':kind?'当前筛选没有记录':'没有符合后缀的记录'} description={complete?'可调整筛选或检查 Ingress 主机名。':'点击重新扫描查看差异。扫描期间不会写入 DNS。'}/>}</div>
  <p className="sub cluster-note">人工记录、外部控制器和 UID 冲突不会进入计划。来源消失仅提示复核，不会自动删除 DNS。</p>
 </section>;
}

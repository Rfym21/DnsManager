import {useEffect,useMemo,useRef,useState} from 'react';
import {useQuery,useMutation,useQueryClient} from '@tanstack/react-query';
import {Link,useNavigate,useParams,useSearchParams} from 'react-router-dom';
import {CheckCheck,RefreshCw,RotateCcw,SearchCheck,X} from 'lucide-react';
import {toast} from 'sonner';
import {api,APIError,apiOperation,errorMessage,formatTime,queryString} from '../lib/api';
import {loadPlan,planLink,previewReverse} from '../lib/dns-plans';
import type {Job,List} from '../lib/types';
import type {Schemas} from '../generated/contracts';
import {useAuth} from '../lib/context';
import {Badge,Button,Confirm,Drawer,EmptyState,ErrorState,Field,LoadingBoundary,PageHeader,Pagination} from '../components/ui';
import './jobs.css';
const stateLabels:Record<string,string>={queued:'排队中',retry:'等待重试',running:'执行中',succeeded:'成功',failed:'失败',cancelled:'已取消',partial:'部分成功',unknown:'结果未知',skipped:'已跳过'};
interface JobItem{index:number;resource_id:string;state:string;detail?:Record<string,unknown>;}
interface JobDetail{job:Job;items:JobItem[];}
interface JobEvent{id:string;level:string;message:string;data?:unknown;created_at:string;}
const pageSize=50;
const logPageSize=200;
const pollInterval=10000;
const isActive=(job?:Job)=>!!job&&['queued','retry','running'].includes(job.state);
const progressText=(job:Job)=>job.total!==undefined&&job.total>0?`${job.completed??0} / ${job.total} 项`:'—';

function JobOutput({label,children}:{label:string;children:string}){
 return <pre className="log-view job-output" role="region" aria-label={label} tabIndex={0}>{children}</pre>;
}

export function JobsPage(){
 const{id}=useParams();
 return id?<JobDetails key={id} id={id}/>:<JobList/>;
}

function JobList(){
 const startRef=useRef<HTMLDivElement>(null);
 const[params,setParams]=useSearchParams();
 const requested=Number(params.get('page'));
 const page=Number.isSafeInteger(requested)&&requested>0?Math.min(requested,1000000):1;
 const state=params.get('state')??'';
 const search=queryString({page,page_size:pageSize,state,kind:params.get('kind')??'',domain_id:params.get('domain_id')??'',resource_id:params.get('resource_id')??''});
 const query=useQuery({queryKey:['jobs','list',search],queryFn:({signal})=>api<List<Job>>('/jobs'+search,{signal})});
 const list=query.data;
 function changePage(next:number,filter=state){
  const updated=new URLSearchParams(params);
  if(next===1)updated.delete('page');else updated.set('page',String(next));
  if(filter)updated.set('state',filter);else updated.delete('state');
  setParams(updated);
 }
 return <>
  <PageHeader title="任务中心" description="批量变更、证书与自动化的执行结果。" action={<Button pending={query.isFetching} onClick={()=>query.refetch()}><RefreshCw size={16}/>刷新</Button>}/>
  <div className="toolbar"><select aria-label="任务状态筛选" value={state} onChange={e=>changePage(1,e.target.value)}>
   <option value="">全部任务状态</option>
   {Object.entries(stateLabels).map(([value,label])=><option key={value} value={value}>{label}</option>)}
  </select></div>
  <div ref={startRef} tabIndex={-1} role="region" aria-label="任务列表">
   <LoadingBoundary pending={query.isPending} error={query.error} hasData={!!list} retry={()=>query.refetch()} requestKey={search}>
    <div className="table-card">
     <div className="table-scroll"><table className="responsive-table">
      <thead><tr><th>任务</th><th>阶段 / 进度</th><th>状态</th><th>创建时间</th><th>查看</th></tr></thead>
      <tbody>{list?.items.map(item=><tr key={item.id}>
       <td className="row-title">{item.name||item.kind||item.id}</td><td data-label="阶段 / 进度">{item.phase||progressText(item)}</td><td data-label="状态"><Badge tone={item.state}>{stateLabels[item.state]??item.state}</Badge></td><td data-label="创建时间"><span className="whitespace-nowrap">{formatTime(item.created_at)}</span></td>
       <td className="row-actions"><Link className="whitespace-nowrap" to={{pathname:'/jobs/'+item.id,search:params.toString()}}>查看详情</Link></td>
      </tr>)}</tbody>
     </table></div>
     {list&&!list.items.length&&<EmptyState title="暂无执行任务" description={params.size?'请调整筛选条件或返回上一页。':'从 DNS 批量工具、证书或自动化策略发起操作。'}/>}
     {list&&<Pagination page={page} total={list.pagination?.total} pageSize={pageSize} onPage={changePage} startRef={startRef}/>}
    </div>
   </LoadingBoundary>
  </div>
 </>;
}

// Only REST responses advance this cursor. A live event may arrive while an older page is in flight.
async function readLogs(id:string,previous:JobEvent[],signal:AbortSignal){
 let after=previous.at(-1)?.id;
 const added:JobEvent[]=[];
 for(;;){
  const {items}=await api<List<JobEvent>>('/jobs/'+id+'/logs'+queryString({after}),{signal});
  added.push(...items);
  if(items.length<logPageSize)break;
  const next=items.at(-1)?.id;
  if(!next||next===after)throw new Error('读取日志时游标没有前进，请刷新重试');
  after=next;
 }
 return added.length?previous.concat(added):previous;
}

type DenyAccess=(error:APIError)=>void;
function accessLost(error:unknown):error is APIError{
 return error instanceof APIError&&[401,403,404].includes(error.status);
}
// A failed refetch normally keeps cached data visible. Losing access to either
// side of a DNS plan must instead discard all job observers and live events.
async function watchAccess<T>(request:Promise<T>,signal:AbortSignal,deny:DenyAccess){
 try{return await request;}
 catch(error){if(!signal.aborted&&accessLost(error))deny(error);throw error;}
}
function useJobHistory(id:string,deny:DenyAccess,job?:Job){
 const client=useQueryClient();
 const active=isActive(job);
 const wasActive=useRef(false);
 const[live,setLive]=useState<JobEvent[]>([]);
 const logs=useQuery({
  queryKey:['job-logs',id],
  queryFn:({queryKey,signal})=>watchAccess(readLogs(id,client.getQueryData<JobEvent[]>(queryKey)??[],signal),signal,deny),
  gcTime:0,
  enabled:!!job,
  refetchInterval:active?pollInterval:false,
 });
 useEffect(()=>{
  if(wasActive.current&&!active){
   // A detail poll can report completion before the stream sends its last page.
   const queryKey=['job-logs',id];
   void client.cancelQueries({queryKey});
   void client.invalidateQueries({queryKey});
   // Refresh item results after committing the terminal state. An immediate retry
   // then transitions back to active and opens a new stream even if both replies are fast.
   void client.invalidateQueries({queryKey:['jobs',id]});
   void client.invalidateQueries({queryKey:['jobs','list']});
  }
  wasActive.current=active;
 },[active,client,id]);
 useEffect(()=>{
  if(!active||logs.isPending||typeof EventSource==='undefined')return;
  const after=client.getQueryData<JobEvent[]>(['job-logs',id])?.at(-1)?.id;
  const source=new EventSource('/api/v1/jobs/'+id+'/events'+queryString({after}),{withCredentials:true});
  const queryKey=['jobs',id];
  const progress=(event:MessageEvent)=>{
   try{
    const current:Job=JSON.parse(event.data);
    if(!isActive(current)){
     source.close();
     void client.cancelQueries({queryKey});
    }
    client.setQueryData<JobDetail>(queryKey,before=>before?{...before,job:current}:before);
   }catch{void client.invalidateQueries({queryKey});}
  };
  const log=(event:MessageEvent)=>{
   try{
    const item:JobEvent=JSON.parse(event.data);
    setLive(before=>[...before,item]);
   }catch{void client.invalidateQueries({queryKey:['job-logs',id]});}
  };
  // The server closes an established stream when a grant is revoked. Check
  // REST access immediately, before waiting for the next polling interval.
  const disconnected=()=>{void client.invalidateQueries({queryKey});};
  source.addEventListener('error',disconnected);
  source.addEventListener('progress',progress as EventListener);
  source.addEventListener('state',progress as EventListener);
  source.addEventListener('log',log as EventListener);
  return ()=>{
   source.removeEventListener('error',disconnected);
   source.removeEventListener('progress',progress as EventListener);
   source.removeEventListener('state',progress as EventListener);
   source.removeEventListener('log',log as EventListener);
   source.close();
  };
 },[active,client,id,logs.isPending]);
 const text=useMemo(()=>{
  const entries=new Map<string,JobEvent>();
  for(const item of live)entries.set(item.id,item);
  for(const item of logs.data??[])entries.set(item.id,item);
  // Decimal event IDs can be larger than Number.MAX_SAFE_INTEGER.
  return [...entries.values()].sort((a,b)=>a.id.length-b.id.length||a.id.localeCompare(b.id))
   .map(log=>formatTime(log.created_at)+' ['+log.level+'] '+log.message).join('\n');
 },[live,logs.data]);
 return {logs,text};
}

function JobDetails({id}:{id:string}){
 const[denied,setDenied]=useState<APIError>();
 const client=useQueryClient();
 useEffect(()=>{
  if(!denied)return;
  client.removeQueries({queryKey:['jobs','list'],type:'inactive'});
  client.removeQueries({queryKey:['jobs',id],type:'inactive'});
  client.removeQueries({queryKey:['job-logs',id],type:'inactive'});
 },[denied,client,id]);
 if(denied)return <><Link to="/jobs">返回任务中心</Link><ErrorState error={denied}/></>;
 return <JobContent id={id} deny={setDenied}/>;
}

function JobContent({id,deny}:{id:string;deny:DenyAccess}){
 const {session}=useAuth();
 const navigate=useNavigate();
 const [params]=useSearchParams();
 const client=useQueryClient();
 const[resolving,setResolving]=useState(false);
 const[resolution,setResolution]=useState<Schemas['post_api_v1_jobs_id_resolveRequest']['resolution']|''>('');
 const[reason,setReason]=useState('');
 const[verified,setVerified]=useState(false);
 const[retrying,setRetrying]=useState(false);
 const[actionError,setActionError]=useState<unknown>();
 const query=useQuery({
  queryKey:['jobs',id],queryFn:({signal})=>watchAccess(api<JobDetail>('/jobs/'+id,{signal}),signal,deny),
  gcTime:0,staleTime:0,
  refetchInterval:({state})=>isActive(state.data?.job)?pollInterval:false,
 });
 const detail=query.data;
 const job=detail?.job;
 const message=job?.message||job?.error_message;
 const {logs,text}=useJobHistory(id,deny,job);
 const isPlan=job?.kind==='dns_plan_apply'||job?.kind==='dns_plan_preview';
 const planID=isPlan&&!session?.domain_id&&session?.user.role!=='domain'?job.resource_id:undefined;
 const planQuery=useQuery({
  queryKey:['job-plan',planID,job?.state],enabled:!!planID&&job?.kind==='dns_plan_apply'&&!isActive(job),
  queryFn:({signal})=>watchAccess(loadPlan(planID!,signal,1,1),signal,deny),
  gcTime:0,staleTime:0,
 });
 const plan=planQuery.isSuccess&&planQuery.data.plan.apply_job_id===id?planQuery.data.plan:undefined;
 const canRetryPlan=!!plan?.can_retry&&!plan.can_reconcile&&!!job&&['failed','partial'].includes(job.state);
 function refresh(){void query.refetch();void logs.refetch();if(planQuery.isEnabled)void planQuery.refetch();}
 function report(error:unknown){if(accessLost(error)&&error.code==='forbidden')deny(error);else setActionError(error);}
 const reverse=useMutation({mutationFn:()=>previewReverse(planID!),onError:report});
 const retry=useMutation({
  mutationFn:()=>api<{job:Job}>('/jobs/'+id+'/retry',{method:'POST',json:{}}),
  onSuccess:({job})=>{
   setRetrying(false);setActionError(undefined);
   client.setQueryData<JobDetail>(['jobs',id],before=>before?{...before,job}:before);
   void client.invalidateQueries({queryKey:['jobs','list']});
   refresh();toast.success('已提交继续执行请求');
  },onError:report,
 });
 const reconcile=useMutation({
  mutationFn:()=>api<JobDetail>('/jobs/'+id+'/reconcile',{method:'POST',json:{}}),
  onSuccess:()=>{setActionError(undefined);refresh();toast.success('已核对平台记录，请查看逐项结果');},onError:report,
 });
 const resolve=useMutation({
  mutationFn:()=>{
   if(!resolution||!verified||!reason.trim())throw new Error('请选择核对结果，确认已人工检查，并填写理由');
   return apiOperation('post_api_v1_jobs_id_resolve',{params:{id},json:{resolution,reason:reason.trim()}});
  },
  onSuccess:()=>{setResolving(false);setActionError(undefined);refresh();toast.success('人工核对结果已记录');},onError:setActionError,
 });
 function openRetry(){setActionError(undefined);setRetrying(true);}
 function closeRetry(){if(!retry.isPending){setActionError(undefined);setRetrying(false);}}
 function closeResolve(){if(!resolve.isPending){setActionError(undefined);setResolving(false);}}
 const cancel=useMutation({
  mutationFn:()=>api('/jobs/'+id+'/cancel',{method:'POST',json:{}}),
  onSuccess:()=>{query.refetch();toast.success('已提交取消请求');},onError:e=>accessLost(e)?deny(e):toast.error(errorMessage(e)),
 });
 return <>
  <PageHeader title={job?.name||'任务执行详情'} description="查看执行进度、逐项结果与脱敏日志。" action={<>
   <Link to={{pathname:'/jobs',search:params.toString()}}>返回任务中心</Link>
   <Button pending={query.isFetching} onClick={refresh}><RefreshCw size={16}/>刷新</Button>
   {isActive(job)&&<Button pending={cancel.isPending} onClick={()=>cancel.mutate()}><X size={16}/>请求取消</Button>}
   {job&&job.kind==='deployments'&&['unknown','partial'].includes(job.state)&&session?.user.role==='admin'&&!session.domain_id&&<Button onClick={()=>{setResolution('');setReason('');setVerified(false);setActionError(undefined);setResolving(true);}}><CheckCheck size={16}/>记录人工核对</Button>}
   {job&&!isPlan&&['unknown','partial','failed'].includes(job.state)&&<>{['record_batch','schedules','monitors','optimizations'].includes(job.kind??'')&&<Button pending={reconcile.isPending} onClick={()=>reconcile.mutate()}><SearchCheck size={16}/>核对平台结果</Button>}<Button disabled={reconcile.isPending} onClick={openRetry}><RotateCcw size={16}/>继续未完成项</Button></>}
  </>}/>
  <LoadingBoundary pending={query.isPending} error={query.error} hasData={!!query.data} retry={()=>query.refetch()}>{job&&<>{!!actionError&&!resolving&&!retrying&&<ErrorState inline error={actionError}/>}
   {planID&&<section className="card">
    <div className="card-header"><h2>DNS 计划</h2><Link to={planLink(planID)}>查看分组差异</Link></div>
    {job.kind==='dns_plan_preview'?<p>采集仅读取记录。采集失败或取消后，请重新生成预览。</p>:<>
     <p>取消仅停止未发送的操作。结果未知时请先核对平台记录，已确认成功的项目不会重发。</p>
     {planQuery.error&&<ErrorState inline error={planQuery.error} retry={()=>planQuery.refetch()}/>}
     {plan?.can_reverse&&<p>恢复会重新读取目标，只处理本次写入且未被再次修改的记录。预览后需单独确认。</p>}
     {plan&&(plan.can_reverse||plan.can_retry||plan.can_reconcile)&&<div className="form-actions" style={{flexWrap:'wrap'}}>
      {plan.can_reconcile&&<Button pending={reconcile.isPending} disabled={reverse.isPending||retry.isPending} onClick={()=>reconcile.mutate()}><SearchCheck size={16}/>核对平台结果</Button>}
      {canRetryPlan&&<Button disabled={reverse.isPending||reconcile.isPending} onClick={openRetry}><RotateCcw size={16}/>继续未完成项</Button>}
      {plan.can_reverse&&<Button pending={reverse.isPending} disabled={reconcile.isPending||retry.isPending} onClick={()=>reverse.mutate(undefined,{onSuccess:({plan_id})=>navigate(planLink(plan_id))})}>生成恢复预览</Button>}
     </div>}
    </>}
   </section>}
   <section className="card">
    <div className="card-header"><h2>{job.phase||job.kind||'任务执行'}</h2><Badge tone={job.state}>{stateLabels[job.state]??job.state}</Badge></div>
    {message&&<p>{message}</p>}
    {job.total!==undefined&&job.total>0?<><div className="progress-track" role="progressbar" aria-valuenow={job.completed??0} aria-valuemin={0} aria-valuemax={job.total} aria-label="已处理任务项"><i style={{width:`${Math.min(100,((job.completed??0)/job.total)*100)}%`}}/></div><p>{progressText(job)}</p></>:isActive(job)&&<p>暂时无法估计剩余时间。</p>}
    <dl className="definition"><dt>任务 ID</dt><dd className="mono">{job.id}</dd><dt>尝试次数</dt><dd>{job.attempt??0} / {job.max_attempts??'—'}</dd><dt>下次执行时间</dt><dd>{formatTime(job.next_run_at)}</dd><dt>创建时间</dt><dd>{formatTime(job.created_at)}</dd><dt>更新时间</dt><dd>{formatTime(job.updated_at)}</dd></dl>
   </section>
   {job.result&&
    <section className="card"><h2>任务返回结果</h2>{typeof job.result==='object'&&('remaining' in job.result||job.result.unlimited===true)&&<p role="status">{job.result.unlimited===true?'免费来源，无请求额度限制':`剩余请求 ${job.result.remaining??'—'} 次`} · {String(job.result.source_provider??'')}</p>}<JobOutput label="任务返回结果">{JSON.stringify(job.result,null,2)}</JobOutput></section>
   }{detail?.items&&
    <section className="card"><h2>逐项结果</h2>
     {!detail.items.length?<p>暂无逐项结果。{isActive(job)?'任务执行期间会自动刷新。':'可在下方查看执行日志。'}</p>:
      <div className="table-scroll"><table className="responsive-table">
        <thead><tr><th>项目</th><th>结果</th><th>详情</th></tr></thead>
        <tbody>{detail.items.map(item=><tr key={item.index}>
          <td className="row-title">{item.resource_id||item.index+1}</td>
          <td data-label="结果"><Badge tone={item.state}>{stateLabels[item.state]??item.state}</Badge></td>
          <td data-label="详情">{typeof item.detail?.message==='string'?item.detail.message:'—'}{item.detail&&<details style={{textAlign:'left'}}><summary>查看项目详情</summary><JobOutput label={`第 ${item.index+1} 项详情`}>{JSON.stringify(item.detail,null,2)}</JobOutput></details>}</td>
        </tr>)}</tbody>
      </table></div>}
    </section>
   }<section className="card"><h2>执行日志</h2>
     {logs.error&&<ErrorState inline error={logs.error} retry={()=>logs.refetch()}/>}
     <JobOutput label="执行日志">{text||(logs.isPending?'正在加载执行日志…':'暂无执行日志。')}</JobOutput>
    </section>
   </>}
  </LoadingBoundary>
  <Drawer open={resolving} onClose={closeResolve} title="记录部署人工核对" description="先在外部平台检查目标证书及相关部署变更，再记录结果。" footer={<><Button disabled={resolve.isPending} onClick={closeResolve}>取消</Button><Button variant="primary" form="deployment-resolve" type="submit" pending={resolve.isPending} disabled={!resolution||!verified||!reason.trim()}>记录核对结果</Button></>}><form id="deployment-resolve" onSubmit={event=>{event.preventDefault();resolve.mutate();}}>{!!actionError&&<ErrorState inline error={actionError}/>}<Field label="人工核对结果"><select required value={resolution} onChange={event=>setResolution(event.target.value as typeof resolution)}><option value="">选择已核实的结果</option><option value="confirmed_success">目标证书及相关部署操作已完成</option><option value="confirmed_no_write">确认没有发生任何外部写入</option></select></Field>{resolution==='confirmed_success'&&<p>任务将标记成功并记录当前证书代次；确认前请检查目标指纹和部署操作。</p>}{resolution==='confirmed_no_write'&&<p>任务将标记失败并允许重新执行。仍有未完成或不明目标时，请先在外部平台核对并完成，保留本任务记录。</p>}<Field label="核对理由" help="填写核对方式、目标及结论，会与操作人一同写入审计日志。"><textarea required maxLength={1000} rows={5} value={reason} onChange={event=>setReason(event.target.value)}/></Field><label className="check-field"><input type="checkbox" checked={verified} onChange={event=>setVerified(event.target.checked)}/>我已在外部平台人工核对证书及所有相关部署操作</label></form></Drawer>
  <Confirm open={retrying&&(!isPlan||canRetryPlan)} onClose={closeRetry} title="继续未完成任务项" description="保留当前任务和已完成记录。结果未知的 DNS 变更先只读核对；无法确认的项目保持未知状态。" pending={retry.isPending} error={actionError} onConfirm={()=>retry.mutate()}/>
 </>;
}

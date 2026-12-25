import {useEffect,useMemo,useRef,useState} from 'react';
import {useQuery,useMutation,useQueryClient} from '@tanstack/react-query';
import {Link,useParams,useSearchParams} from 'react-router-dom';
import {CheckCheck,RefreshCw,RotateCcw,SearchCheck,X} from 'lucide-react';
import {toast} from 'sonner';
import {api,apiOperation,errorMessage,formatTime,queryString} from '../lib/api';
import type {Job,List} from '../lib/types';
import type {Schemas} from '../generated/contracts';
import {useAuth} from '../lib/context';
import {Badge,Button,Confirm,Drawer,EmptyState,ErrorState,Field,LoadingBoundary,PageHeader,Pagination} from '../components/ui';
const stateLabels:Record<string,string>={queued:'排队中',retry:'等待重试',running:'执行中',succeeded:'成功',failed:'失败',cancelled:'已取消',partial:'部分成功',unknown:'结果未知',skipped:'已跳过'};
interface JobItem{index:number;resource_id:string;state:string;detail?:Record<string,unknown>;}
interface JobDetail{job:Job;items:JobItem[];}
interface JobEvent{id:string;level:string;message:string;data?:unknown;created_at:string;}
const pageSize=50;
const logPageSize=200;
const pollInterval=10000;
const isActive=(job?:Job)=>!!job&&['queued','retry','running'].includes(job.state);

export function JobsPage(){
 const{id}=useParams();
 return id?<JobDetails key={id} id={id}/>:<JobList/>;
}

function JobList(){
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
  <LoadingBoundary pending={query.isPending} error={query.error} hasData={!!list} retry={()=>query.refetch()} requestKey={search}>
   <div className="table-card">
    <div className="table-scroll"><table>
     <thead><tr><th>任务</th><th>阶段</th><th>状态</th><th>创建时间</th><th>查看</th></tr></thead>
     <tbody>{list?.items.map(item=><tr key={item.id}>
      <td>{item.name??item.kind??item.id}</td><td>{item.phase??'—'}</td><td><Badge tone={item.state}>{stateLabels[item.state]??item.state}</Badge></td><td>{formatTime(item.created_at)}</td>
      <td><Link to={{pathname:'/jobs/'+item.id,search:params.toString()}}>查看详情</Link></td>
     </tr>)}</tbody>
    </table></div>
    {list&&!list.items.length&&<EmptyState title="暂无执行任务" description={params.size?'请调整筛选条件或返回上一页。':'从 DNS 批量工具、证书或自动化策略发起操作。'}/>}
    {list&&<Pagination page={page} total={list.pagination?.total} pageSize={pageSize} onPage={changePage}/>}
   </div>
  </LoadingBoundary>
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

function useJobHistory(id:string,job?:Job){
 const client=useQueryClient();
 const active=isActive(job);
 const wasActive=useRef(false);
 const[live,setLive]=useState<JobEvent[]>([]);
 const logs=useQuery({
  queryKey:['job-logs',id],
  queryFn:({queryKey,signal})=>readLogs(id,client.getQueryData<JobEvent[]>(queryKey)??[],signal),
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
  source.addEventListener('progress',progress as EventListener);
  source.addEventListener('state',progress as EventListener);
  source.addEventListener('log',log as EventListener);
  return ()=>{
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
 const {session}=useAuth();
 const [params]=useSearchParams();
 const client=useQueryClient();
 const[resolving,setResolving]=useState(false);
 const[resolution,setResolution]=useState<Schemas['post_api_v1_jobs_id_resolveRequest']['resolution']|''>('');
 const[reason,setReason]=useState('');
 const[verified,setVerified]=useState(false);
 const[retrying,setRetrying]=useState(false);
 const[actionError,setActionError]=useState<unknown>();
 const query=useQuery({
  queryKey:['jobs',id],queryFn:({signal})=>api<JobDetail>('/jobs/'+id,{signal}),
  refetchInterval:({state})=>isActive(state.data?.job)?pollInterval:false,
 });
 const detail=query.data;
 const job=detail?.job;
 const {logs,text}=useJobHistory(id,job);
 function refresh(){void query.refetch();void logs.refetch();}
 const retry=useMutation({
  mutationFn:()=>api<{job:Job}>('/jobs/'+id+'/retry',{method:'POST',json:{}}),
  onSuccess:({job})=>{
   setRetrying(false);setActionError(undefined);
   client.setQueryData<JobDetail>(['jobs',id],before=>before?{...before,job}:before);
   void client.invalidateQueries({queryKey:['jobs','list']});
   refresh();toast.success('已提交继续执行请求');
  },onError:setActionError,
 });
 const reconcile=useMutation({
  mutationFn:()=>api<JobDetail>('/jobs/'+id+'/reconcile',{method:'POST',json:{}}),
  onSuccess:()=>{setActionError(undefined);refresh();toast.success('已核对平台记录，请查看逐项结果');},onError:setActionError,
 });
 const resolve=useMutation({
  mutationFn:()=>{
   if(!resolution||!verified||!reason.trim())throw new Error('请选择核对结果，确认已人工检查，并填写理由');
   return apiOperation('post_api_v1_jobs_id_resolve',{params:{id},json:{resolution,reason:reason.trim()}});
  },
  onSuccess:()=>{setResolving(false);setActionError(undefined);refresh();toast.success('人工核对结果已记录');},onError:setActionError,
 });
 const cancel=useMutation({
  mutationFn:()=>api('/jobs/'+id+'/cancel',{method:'POST',json:{}}),
  onSuccess:()=>{query.refetch();toast.success('已提交取消请求');},onError:e=>toast.error(errorMessage(e)),
 });
 return <>
  <PageHeader title={job?.name??'任务执行详情'} description="任务状态可刷新恢复，可查看真实阶段、逐项结果与脱敏日志。" action={<>
   <Link to={{pathname:'/jobs',search:params.toString()}}>返回任务中心</Link>
   <Button pending={query.isFetching} onClick={refresh}><RefreshCw size={16}/>刷新</Button>
   {isActive(job)&&<Button pending={cancel.isPending} onClick={()=>cancel.mutate()}><X size={16}/>请求取消</Button>}
   {job&&job.kind==='deployments'&&['unknown','partial'].includes(job.state)&&session?.user.role==='admin'&&!session.domain_id&&<Button onClick={()=>{setResolution('');setReason('');setVerified(false);setActionError(undefined);setResolving(true);}}><CheckCheck size={16}/>记录人工核对</Button>}
   {job&&['unknown','partial','failed'].includes(job.state)&&<>{['record_batch','schedules','monitors','optimizations'].includes(job.kind??'')&&<Button pending={reconcile.isPending} onClick={()=>reconcile.mutate()}><SearchCheck size={16}/>核对平台结果</Button>}<Button disabled={reconcile.isPending} onClick={()=>setRetrying(true)}><RotateCcw size={16}/>继续未完成项</Button></>}
  </>}/>
  <LoadingBoundary pending={query.isPending} error={query.error} hasData={!!query.data} retry={()=>query.refetch()}>{job&&<>{!!actionError&&<ErrorState inline error={actionError}/>}
    <section className="card"><div className="card-header"><h2>{job.phase??job.kind??'任务执行'}</h2><Badge tone={job.state}>{stateLabels[job.state]??job.state}</Badge></div><p>{job.message??job.error_message??'等待任务事件更新'}</p>{job.total!==undefined&&job.total>0?<><div className="progress-track" role="progressbar" aria-valuenow={job.completed??0} aria-valuemin={0} aria-valuemax={job.total} aria-label="已处理任务项"><i style={{width:`${Math.min(100,((job.completed??0)/job.total)*100)}%`}}/></div><p>{job.completed??0} / {job.total} 项</p></>:<p>此阶段无法估计剩余时间。</p>}<dl className="definition"><dt>任务 ID</dt><dd className="mono">{job.id}</dd><dt>尝试次数</dt><dd>{job.attempt??0} / {job.max_attempts??'—'}</dd><dt>下次执行时间</dt><dd>{formatTime(job.next_run_at)}</dd><dt>创建时间</dt><dd>{formatTime(job.created_at)}</dd><dt>更新时间</dt><dd>{formatTime(job.updated_at)}</dd></dl></section>
   {job.result&&
    <section className="card"><h2>任务返回结果</h2>{('remaining' in job.result||job.result.unlimited===true)&&<p role="status">{job.result.unlimited===true?'免费来源，无请求额度限制':`剩余请求 ${job.result.remaining??'—'} 次`} · {String(job.result.source_provider??'')}</p>}<pre className="log-view">{JSON.stringify(job.result,null,2)}</pre></section>
   }{detail?.items&&
    <section className="card"><h2>逐项结果</h2><div className="table-scroll"><table><thead><tr><th>项目</th><th>结果</th><th>详情</th></tr></thead><tbody>{detail.items.map(item=><tr key={item.index}><td>{item.resource_id||item.index+1}</td><td><Badge tone={item.state}>{stateLabels[item.state]??item.state}</Badge></td><td>{typeof item.detail?.message==='string'?item.detail.message:'—'}{item.detail&&<details style={{textAlign:'left'}}><summary>查看项目详情</summary><pre className="log-view">{JSON.stringify(item.detail,null,2)}</pre></details>}</td></tr>)}</tbody></table></div></section>
   }<section className="card"><h2>执行日志</h2>
     {logs.error&&<ErrorState inline error={logs.error} retry={()=>logs.refetch()}/>}
     <pre className="log-view" style={{marginTop:16}}>{text||(logs.isPending?'正在加载执行日志…':'暂无执行日志。')}</pre>
    </section>
   </>}
  </LoadingBoundary>
  <Drawer open={resolving} onClose={()=>!resolve.isPending&&setResolving(false)} title="记录部署人工核对" description="先在外部平台检查目标证书及相关部署变更，再记录结果。" footer={<><Button disabled={resolve.isPending} onClick={()=>setResolving(false)}>取消</Button><Button variant="primary" form="deployment-resolve" type="submit" pending={resolve.isPending} disabled={!resolution||!verified||!reason.trim()}>记录核对结果</Button></>}><form id="deployment-resolve" onSubmit={event=>{event.preventDefault();resolve.mutate();}}>{!!actionError&&<ErrorState inline error={actionError}/>}<Field label="人工核对结果"><select required value={resolution} onChange={event=>setResolution(event.target.value as typeof resolution)}><option value="">选择已核实的结果</option><option value="confirmed_success">目标证书及相关部署操作已完成</option><option value="confirmed_no_write">确认没有发生任何外部写入</option></select></Field>{resolution==='confirmed_success'&&<p>任务将标记成功并记录当前证书代次；确认前请检查目标指纹和部署操作。</p>}{resolution==='confirmed_no_write'&&<p>任务将标记失败并允许重新执行。仍有未完成或不明目标时，请先在外部平台核对并完成，保留本任务记录。</p>}<Field label="核对理由" help="填写核对方式、目标及结论，会与操作人一同写入审计日志。"><textarea required maxLength={1000} rows={5} value={reason} onChange={event=>setReason(event.target.value)}/></Field><label className="check-field"><input type="checkbox" checked={verified} onChange={event=>setVerified(event.target.checked)}/>我已在外部平台人工核对证书及所有相关部署操作</label></form></Drawer>
  <Confirm open={retrying} onClose={()=>!retry.isPending&&setRetrying(false)} title="继续未完成任务项" description="保留当前任务和已完成记录。结果未知的 DNS 变更先只读核对；无法确认的项目保持未知状态。" pending={retry.isPending} error={actionError} onConfirm={()=>retry.mutate()}/>
 </>;
}

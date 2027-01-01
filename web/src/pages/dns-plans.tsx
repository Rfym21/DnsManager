import {useEffect,useRef,useState} from 'react';
import {keepPreviousData,useMutation,useQuery} from '@tanstack/react-query';
import {Link,useNavigate,useSearchParams} from 'react-router-dom';
import {ArrowLeftRight,Download,RefreshCw} from 'lucide-react';
import {api,APIError,formatTime,queryString} from '../lib/api';
import {useAuth} from '../lib/context';
import {kinds,loadPlan,planLink,planModes,planStates,previewReverse,type GroupKind,type Plan,type QueuedPlan} from '../lib/dns-plans';
import type {Account,Domain,Job,List} from '../lib/types';
import {Badge,Button,EmptyState,ErrorState,Field,InlinePending,LoadingBoundary,PageHeader,Pagination,TaskProgress} from '../components/ui';
import {PlanGroups} from '../components/plan-groups';
import './dns-plans.css';

const jobStates:Record<string,string>={queued:'排队中',retry:'等待重试',running:'执行中',succeeded:'成功',failed:'失败',cancelled:'已取消',unknown:'结果未知',partial:'部分成功'};
const sourceLabels={compare:'来源快照',reverse:'写入前快照',restore:'历史快照',cluster:'集群期望状态'};
const listSize=20;
const groupSize=50;
const active=(plan?:Plan)=>plan?.status==='collecting'||['queued','running','retry'].includes(plan?.job_state??'');
const canonical=(domain:Domain)=>(domain.ascii_name||domain.name).replace(/[.]$/,'').toLowerCase();
const canCompare=(a:Domain,b:Domain)=>canonical(a)===canonical(b)&&a.account_id!==b.account_id&&
 (a.provider!==b.provider||!a.provider_domain_id||a.provider_domain_id!==b.provider_domain_id);

function usePlanDomains(admin:boolean,enabled:boolean){
 const domains=useQuery({queryKey:['domains','dns-plan'],queryFn:({signal})=>api<List<Domain>>('/domains',{signal}),enabled,gcTime:0});
 const accounts=useQuery({queryKey:['accounts'],queryFn:({signal})=>api<List<Account>>('/accounts',{signal}),enabled:enabled&&admin});
 const options=domains.isSuccess?domains.data.items:[];
 const names=new Map(admin&&accounts.isSuccess?accounts.data.items.map(account=>[account.id,account.name]):[]);
 function accountLabel(domain:Domain){
  const name=names.get(domain.account_id);
  return name?name+' · '+domain.account_id:domain.account_id;
 }
 return {admin,domains,options,accountLabel};
}
type PlanDomains=ReturnType<typeof usePlanDomains>;

function PairPicker({sourceID,targetID,directory}:{sourceID:string;targetID:string;directory:PlanDomains}){
 const navigate=useNavigate();
 const {admin,domains,options,accountLabel}=directory;
 const create=useMutation({mutationKey:['compare',sourceID,targetID],mutationFn:()=>api<QueuedPlan>('/dns-plans',{method:'POST',json:{source_domain_id:sourceID,target_domain_id:targetID}})});
 const source=options.find(item=>item.id===sourceID);
 const targets=source?options.filter(item=>canCompare(source,item)):[];
 const target=targets.find(item=>item.id===targetID);
 function option(item:Domain){
  return <option key={item.id} value={item.id}>{item.name} · {item.provider} · {accountLabel(item)}</option>;
 }
 function change(source:string,target=''){
  create.reset();
  navigate('/dns-plans'+queryString({source_domain_id:source,target_domain_id:target}),{replace:true});
 }
 return <section className="card">
  <div className="card-header"><h2>选择同名域</h2><Badge>只读采集</Badge></div>
  <LoadingBoundary pending={domains.isPending} error={domains.error} retry={()=>domains.refetch()} rows={2}>
   <div className="plan-pair">
    <Field label="来源账户与域名" showSelection><select value={source?.id??''} onChange={e=>change(e.target.value)}><option value="">选择来源</option>{options.map(option)}</select></Field>
    <Button aria-label="交换来源和目标" disabled={!target} onClick={()=>change(targetID,sourceID)}><ArrowLeftRight size={16}/></Button>
    <Field label="目标账户与域名" showSelection><select disabled={!targets.length} value={target?.id??''} onChange={e=>change(sourceID,e.target.value)}><option value="">选择目标</option>{targets.map(option)}</select></Field>
    <Button variant="primary" pending={create.isPending} disabled={!target} onClick={()=>create.mutate(undefined,{onSuccess:({plan_id})=>navigate(planLink(plan_id))})}>生成对照预览</Button>
   </div>
   <p>{!options.length?'没有可读域名，请先在两个账户中登记同一域名并授予读取权限。':source&&!targets.length?'没有匹配的目标。请确认另一账户已登记同名域、有读取权限，且指向不同区域。':target&&!admin&&!target.permissions?.includes('dns:write')?'你可以对照这两个区域。写入需要目标域名的写权限。':'两个账户需指向不同的远端区域。生成预览会分别采集完整快照，不会修改解析记录。'}</p>
   {create.error&&<ErrorState inline error={create.error}/>}
  </LoadingBoundary>
 </section>;
}

function PlanList(){
 const[page,setPage]=useState(1);
 const startRef=useRef<HTMLHeadingElement>(null);
 const query=useQuery({
  queryKey:['dns-plans',page],gcTime:0,staleTime:0,
  queryFn:({signal})=>api<List<Plan>>('/dns-plans'+queryString({page,page_size:listSize}),{signal}),
  refetchInterval:({state})=>!state.error&&state.data?.items?.some(active)?5000:false,
 });
 return <section className="card">
  <div className="card-header"><h2 ref={startRef} tabIndex={-1}>最近计划</h2><Button pending={query.isFetching} onClick={()=>query.refetch()}><RefreshCw size={15}/>刷新</Button></div>
  <LoadingBoundary pending={query.isPending} error={query.error} retry={()=>query.refetch()}>
   {query.data?.items?.length?query.data.items.map(plan=><div className="plan-list-row" key={plan.id}>
    <div><Link to={planLink(plan.id)}>{plan.zone} · {planModes[plan.mode]}</Link><span className="cell-secondary">{plan.source_provider} → {plan.target_provider} · {formatTime(plan.created_at)}</span></div>
    <Badge tone={plan.job_state||plan.status}>{plan.status==='claimed'&&plan.job_state?jobStates[plan.job_state]||planStates.claimed:planStates[plan.status]}</Badge>
   </div>):<EmptyState title="暂无计划" description="选择来源和目标后，即可生成第一份对照预览。"/>}
   {query.data&&<Pagination page={page} pageSize={listSize} total={query.data.pagination?.total} onPage={setPage} startRef={startRef}/>}
  </LoadingBoundary>
 </section>;
}

function downloadSummary(plan:Plan){
 // Only include allowlisted summary fields. Never serialize the plan or its groups.
 const summary={mode:plan.mode,source_provider:plan.source_provider,target_provider:plan.target_provider,
  source_time:plan.source_time,target_time:plan.target_time,target_groups:plan.target_groups,
  groups:Object.fromEntries(kinds.map(kind=>[kind,plan.summary?.[kind]??0]))};
 const file=new Blob([JSON.stringify(summary,null,2)],{type:'application/json'});
 const anchor=document.createElement('a');
 anchor.download='dns-plan-summary.json';anchor.href=URL.createObjectURL(file);
 anchor.click();setTimeout(()=>URL.revokeObjectURL(anchor.href),1000);
}

interface OverviewProps {
 plan:Plan;targetAccount?:string;progress?:Job;expired:boolean;refresh:()=>void;pending:boolean;report:(error:unknown)=>void;
}
function PlanOverview({plan,targetAccount,progress,expired,refresh,pending,report}:OverviewProps){
 const navigate=useNavigate();
 const reverse=useMutation({mutationFn:()=>previewReverse(plan.id),onError:report});
 const collecting=plan.status==='collecting';
 const preview=plan.status==='ready'||plan.status==='expired'||plan.status==='claimed';
 const state=expired?'expired':plan.status;
 const jobID=plan.apply_job_id||plan.job_id;
 return <section className="card">
  <div className="card-header">
   <h2>{planModes[plan.mode]} · {plan.zone}</h2>
   <div className="actions">
    <Badge tone={state==='ready'?'success':state==='collecting'?'running':state}>{planStates[state]}</Badge>
    <Button pending={pending} onClick={refresh}><RefreshCw size={15}/>刷新</Button>
    {preview&&<Button disabled={pending} onClick={()=>downloadSummary(plan)}><Download size={15}/>导出脱敏摘要</Button>}
   </div>
  </div>
  <div className="plan-sides">
   <div><h3>{sourceLabels[plan.mode]} · {plan.source_provider}</h3><p>{plan.source_time?formatTime(plan.source_time):collecting?(progress?.completed??0)>0?'来源已采集':'等待采集完成':'无可用快照'}</p></div>
   <div><h3>目标快照 · {plan.target_provider}</h3>
    {plan.mode!=='compare'&&<p>{targetAccount?'目标账户 '+targetAccount:'目标域名 ID '+plan.target_domain_id}</p>}
    <p>{plan.target_time?formatTime(plan.target_time):collecting?'等待采集完成':'无可用快照'}</p>
   </div>
  </div>
  {collecting&&progress?.total?<TaskProgress label="已采集快照" completed={progress.completed??0} total={progress.total}/>:null}
  {plan.mode==='reverse'&&<p>仅恢复原任务已确认写入且此后未被修改的记录。请逐项核对删除或覆盖的范围。</p>}
  {plan.mode==='restore'&&<p>使用历史快照与当前目标对照。请检查快照时间及每组拟恢复的内容。</p>}
  {plan.parent_id&&<p><Link to={planLink(plan.parent_id)}>查看原计划</Link></p>}
  {preview&&<p>目标共 {plan.target_groups} 组 · 策略 {plan.policy_version} · {plan.status==='claimed'?'已绑定执行任务':'预览有效至 '+formatTime(plan.expires_at)}</p>}
  {expired&&<p role="status">预览已过期。请重新采集后再选择记录。</p>}
  {plan.status==='ready'&&!expired&&!plan.can_apply&&<p>此计划仅可查看。{plan.blocked_reason||'当前权限或写入策略不允许提交。'}</p>}
  {plan.status==='ready'&&plan.can_apply&&!plan.can_update&&!expired&&<p>仅开放新增。已有记录保持不变。</p>}
  {plan.status==='failed'&&<p>本次没有生成可用的对照结果。请检查采集任务，处理后重新生成预览。</p>}
  {plan.error_message&&<p role="alert">{plan.error_message}</p>}
  <div className="plan-task">
   {active(plan)&&<InlinePending>{collecting?'正在采集并比对快照':'正在处理写入任务'}</InlinePending>}
   {jobID&&<Link to={'/jobs/'+encodeURIComponent(jobID)}>{plan.apply_job_id?'写入任务':'采集任务'} · {jobStates[plan.job_state??'']||'查看详情'}</Link>}
   {plan.can_reconcile&&<span>请在任务详情中先核对平台结果。</span>}
   {plan.can_retry&&!plan.can_reconcile&&<span>可在任务详情中继续未完成项。</span>}
   {plan.can_reverse&&<Button pending={reverse.isPending} onClick={()=>reverse.mutate(undefined,{onSuccess:({plan_id})=>navigate(planLink(plan_id))})}>生成恢复预览</Button>}
  </div>
  {!!reverse.error&&<ErrorState inline error={reverse.error}/>}
 </section>;
}

function useExpired(plan?:Plan){
 const deadline=Date.parse(plan?.expires_at??'');
 const[elapsed,setElapsed]=useState<number>();
 useEffect(()=>{
  if(!Number.isFinite(deadline))return;
  const timeout=setTimeout(()=>setElapsed(deadline),Math.max(0,deadline-Date.now()));
  return ()=>clearTimeout(timeout);
 },[deadline]);
 return plan?.status==='expired'||plan?.status==='ready'&&(!Number.isFinite(deadline)||elapsed===deadline);
}

function PlanDetail({id,directory}:{id:string;directory:PlanDomains}){
 const[page,setPage]=useState(1);
 const[kind,setKind]=useState<GroupKind>();
 const[denied,setDenied]=useState<APIError>();
 const query=useQuery({
  queryKey:['dns-plan',id,page,kind],queryFn:async({signal})=>{
   const data=await loadPlan(id,signal,page,groupSize,kind);
   const progress=data.plan.status==='collecting'&&data.plan.job_id
    ?(await api<{job:Job}>('/jobs/'+encodeURIComponent(data.plan.job_id),{signal})).job:undefined;
   return {...data,progress};
  },
  gcTime:0,staleTime:0,enabled:!denied,placeholderData:keepPreviousData,
  refetchInterval:({state})=>state.error?false:active(state.data?.plan)?2500:state.data?.plan.status==='ready'?30000:false,
 });
 const plan=query.data?.plan;
 const target=directory.options.find(item=>item.id===plan?.target_domain_id);
 const targetAccount=target&&directory.accountLabel(target);
 const expired=useExpired(plan);
 function report(error:unknown){
  if(error instanceof APIError&&error.code==='forbidden')setDenied(error);
  else if(error instanceof APIError&&[403,409].includes(error.status))void query.refetch();
 }
 if(denied)return <ErrorState error={denied}/>;
 return <LoadingBoundary pending={query.isPending} error={query.error} retry={()=>query.refetch()}>
  {plan&&query.data&&<>
   {plan.mode==='compare'&&<PairPicker directory={directory} sourceID={plan.source_domain_id} targetID={plan.target_domain_id}/>}
   <PlanOverview plan={plan} targetAccount={targetAccount} progress={query.data.progress} pending={query.isFetching} expired={expired} refresh={()=>query.refetch()} report={report}/>
   {['ready','claimed','expired'].includes(plan.status)&&<PlanGroups
    key={[plan.id,plan.version,plan.status,plan.can_apply,plan.can_update,expired].join(':')}
    plan={plan} targetAccount={targetAccount} expired={expired} items={query.data.items??[]} total={query.data.pagination?.total} kind={kind}
    loading={query.isPlaceholderData} page={page} pageSize={groupSize} onPage={setPage}
    onKind={value=>{setPage(1);setKind(value);}} report={report}/>}
  </>}
 </LoadingBoundary>;
}

export default function DNSPlansPage(){
 const {session}=useAuth();
 const[params]=useSearchParams();
 const allowed=!!session&&!session.domain_id&&session.user.role!=='domain';
 const directory=usePlanDomains(session?.user.role==='admin',allowed);
 if(!allowed)return <EmptyState title="当前会话无法跨账户对照" description="请使用拥有两个域名读取权限的账户登录。"/>;
 const id=params.get('id')||params.get('plan_id');
 const sourceID=params.get('source_domain_id')??'';
 const targetID=params.get('target_domain_id')??'';
 return <div className="dns-plans">
  <PageHeader title="DNS 计划" description="按记录组对照来源和目标。先查看差异，再确认要写入的范围。" action={id?<Link className="btn" to="/dns-plans">返回计划列表</Link>:<Link to="/tools">批量工具</Link>}/>
  {id?<PlanDetail key={id} id={id} directory={directory}/>:<>
   <PairPicker sourceID={sourceID} targetID={targetID} directory={directory}/>
   <PlanList/>
  </>}
 </div>;
}

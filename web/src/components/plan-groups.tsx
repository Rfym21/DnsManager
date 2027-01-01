import {useRef,useState} from 'react';
import {useMutation,useQuery} from '@tanstack/react-query';
import {useNavigate} from 'react-router-dom';
import {ChevronDown,ChevronRight} from 'lucide-react';
import {api,APIError,formatTime} from '../lib/api';
import {groupActions,groupKinds,groupResults,kinds,loadPlan,planPath,type GroupKind,type Plan,type PlanGroup,type QueuedPlan} from '../lib/dns-plans';
import type {DNSRecord} from '../lib/types';
import {Badge,Button,Drawer,EmptyState,ErrorState,InlinePending,Pagination} from './ui';
import {useBatchRisk} from './batch-risk';

const maxGroups=10000;
const reviewSize=20;
const suggestions={add:'目标中缺少此组。',same:'内容一致，无需处理。',conflict:'两端内容不同，请核对现有值。',unsupported:'无法无损转换，请手动核对平台能力。',target_only:'保留目标现有记录。'};
const sumGroups=(plan:Plan)=>kinds.reduce((sum,kind)=>sum+(plan.summary?.[kind]??0),0);

function eligible(plan:Plan,item:PlanGroup){
 if(item.result||!item.key||!plan.version||plan.status!=='ready'||!plan.can_apply)return false;
 if(item.action==='create')return item.kind==='add';
 if(!plan.can_update)return false;
 if(item.action==='update')return item.kind==='conflict';
 return item.action==='delete'&&plan.mode==='reverse'&&item.kind==='target_only';
}

function RecordValues({title,records}:{title:string;records?:DNSRecord[]}){
 return <div><strong>{title}</strong>
  {!records?.length?<p>无记录</p>:records.map((record,index)=><div className="plan-value" key={index}>
   {record.type.toUpperCase()==='TXT'?<span>TXT 内容已隐藏</span>:
    (record.values?.length?record.values:[record.value]).map((value,i)=><div className="mono" key={i}>{value}</div>)}
   <small>TTL {record.ttl===1?'自动':record.ttl}{record.priority!=null&&' · 优先级 '+record.priority}{record.weight!=null&&' · 权重 '+record.weight}{record.proxied&&' · 已代理'}{!record.enabled&&' · 已暂停'}</small>
  </div>)}
 </div>;
}

function GroupRow({item,selected,onSelect,review=false}:{item:PlanGroup;selected?:boolean;onSelect?:(checked:boolean)=>void;review?:boolean}){
 const[expanded,setExpanded]=useState(false);
 const canChange=!!onSelect||review;
 const recommendation=canChange&&item.action==='delete'?'仅移除此任务新增且未经修改的记录。':suggestions[item.kind];
 return <article className="plan-group">
  <div className="plan-group-head">
   {onSelect&&<label className="plan-group-select">
    <input type="checkbox" aria-label={'选择'+groupActions[item.action]+' '+item.name+' '+item.type} checked={selected} onChange={e=>onSelect(e.target.checked)}/>
   </label>}
   <button type="button" className="plan-disclosure" aria-expanded={expanded} onClick={()=>setExpanded(!expanded)}>
    {expanded?<ChevronDown size={16}/>:<ChevronRight size={16}/>}
    <span className="mono">{item.name} · {item.type}</span>
   </button>
   <Badge tone={item.kind==='add'?'success':item.kind==='conflict'?'warning':''}>{groupKinds[item.kind]}</Badge>
   {item.result?<Badge tone={item.result}>{groupResults[item.result]??item.result}</Badge>:canChange&&<strong>{groupActions[item.action]}</strong>}
  </div>
  <p>{item.line||'default'}{item.route?' · '+item.route:''} · {recommendation} {item.reasons?.join('，')}</p>
  {expanded&&<div className="plan-sides">
   <RecordValues title={review?'目标原值':'目标快照'} records={item.target}/>
   <RecordValues title={review?'拟写入后':'来源快照'} records={item.source}/>
  </div>}
 </article>;
}

interface ReviewProps {
 plan:Plan;targetAccount?:string;selected:Map<string,PlanGroup>;onClose:()=>void;submit:()=>void;pending:boolean;error:unknown;report:(error:unknown)=>void;
}
function Review({plan,targetAccount,selected,onClose,submit,pending,error,report}:ReviewProps){
 const[confirmed,setConfirmed]=useState(false);
 const[risk,setRisk]=useState(false);
 const[page,setPage]=useState(1);
 const[inspect,setInspect]=useState(false);
 const[diffPage,setDiffPage]=useState(1);
 const selectedStart=useRef<HTMLHeadingElement>(null);
 const excludedStart=useRef<HTMLDivElement>(null);
 const diff=useQuery({
  queryKey:['dns-plan-review',plan.id,plan.version,diffPage],enabled:inspect,retry:false,gcTime:0,
  queryFn:async({signal})=>{
   try{
    const data=await loadPlan(plan.id,signal,diffPage,reviewSize);
    if(data.plan.version!==plan.version||!data.plan.can_apply||data.plan.can_update!==plan.can_update){
     throw new APIError(409,'plan_changed','计划或可用操作已变化，请重新核对');
    }
    return data;
   }catch(error){if(!signal.aborted)report(error);throw error;}
  },
 });
 const excluded=diff.data?.items?.filter(item=>!selected.has(item.key))??[];
 const groups=[...selected.values()];
 const updates=groups.filter(item=>item.action==='update').length;
 const deletes=groups.filter(item=>item.action==='delete').length;
 const risky=updates+deletes>0;
 const protectedKinds:GroupKind[]=['same','unsupported'];
 if(plan.mode!=='reverse')protectedKinds.push('target_only');
 if(!plan.can_update)protectedKinds.push('conflict');
 const percentage=(count:number)=>plan.target_groups?(count/plan.target_groups*100).toFixed(1)+'%':'—';
 return <Drawer open onClose={()=>!pending&&onClose()} title="确认写入范围" description="仅提交下方勾选的记录组。任务启动前会重新校验权限及快照。" footer={<>
  <Button disabled={pending} onClick={onClose}>返回检查</Button>
  <Button variant="primary" pending={pending} disabled={!confirmed||(risky&&!risk)||groups.length>maxGroups||(inspect&&!diff.isSuccess)} onClick={submit}>提交 {groups.length} 组</Button>
 </>}>
  <div className="plan-review">
   <div className="change-preview">
    <strong>目标 {plan.zone} · {plan.target_provider}</strong>
    {targetAccount&&<p>目标账户 {targetAccount}</p>}
    <p>目标域名 ID {plan.target_domain_id}</p>
    <p>新增 {groups.length-updates-deletes} 组 · 更新 {updates} 组 · 删除 {deletes} 组</p>
    <p>目标完整快照共 {plan.target_groups} 组{risky&&'，更新占 '+percentage(updates)+'，删除占 '+percentage(deletes)}</p>
    <p>不提交 {sumGroups(plan)-groups.length} 组。必跳过的类别包括{protectedKinds.map(kind=>groupKinds[kind]+' '+(plan.summary?.[kind]??0)+' 组').join('、')}。其余未选项不变。</p>
    <p>计划版本 <span className="mono">{plan.version}</span></p>
    <p>有效至 {formatTime(plan.expires_at)}</p>
   </div>
   <h3 ref={selectedStart} tabIndex={-1}>拟写入组</h3>
   {groups.slice((page-1)*reviewSize,page*reviewSize).map(item=><GroupRow item={item} key={item.key} review/>)}
   {groups.length>reviewSize&&<Pagination page={page} pageSize={reviewSize} total={groups.length} onPage={setPage} startRef={selectedStart}/>}
   {sumGroups(plan)>groups.length&&<Button aria-expanded={inspect} onClick={()=>setInspect(!inspect)}>{inspect?'收起未提交项':'逐页检查未提交项'}</Button>}
   {inspect&&<div className="plan-group-list" role="group" aria-label="未提交项" aria-busy={diff.isPending} ref={excludedStart} tabIndex={-1}>
    <p className="sub">按完整计划分页，仅列出各页未提交的项。</p>
    {diff.isPending?<InlinePending>读取未提交项</InlinePending>:diff.error?<ErrorState inline error={diff.error} retry={()=>diff.refetch()}/>:<>
     {!excluded.length&&<p>本页记录均已选中。</p>}
     {excluded.map(item=><div className="plan-excluded" key={item.key}>
      <Badge>{eligible(plan,item)?'未勾选':'必跳过'}</Badge> <span className="mono">{item.name} · {item.type} · {item.line}</span>
      <p className="sub">{item.reasons?.join('，')||suggestions[item.kind]}</p>
     </div>)}
     <Pagination page={diffPage} pageSize={reviewSize} total={diff.data?.pagination?.total} onPage={setDiffPage} startRef={excludedStart}/>
    </>}
   </div>}
   <label className="check-field"><input type="checkbox" checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/>我已核对目标、计划版本和选中的 {groups.length} 组记录</label>
   {risky&&<label className="check-field"><input type="checkbox" checked={risk} onChange={e=>setRisk(e.target.checked)}/>我确认更新 {updates} 组、删除 {deletes} 组可能改变在线解析</label>}
   {!!error&&<ErrorState inline error={error}/>}
  </div>
 </Drawer>;
}

interface GroupsProps {
 plan:Plan;targetAccount?:string;expired:boolean;items:PlanGroup[];total?:number;page:number;pageSize:number;kind?:GroupKind;loading:boolean;
 onPage:(page:number)=>void;onKind:(kind?:GroupKind)=>void;report:(error:unknown)=>void;
}
export function PlanGroups({plan,targetAccount,expired,items,total,page,pageSize,kind,loading,onPage,onKind,report}:GroupsProps){
 const navigate=useNavigate();
 const{confirmRisk,riskDialog}=useBatchRisk();
 const[selected,setSelected]=useState(new Map<string,PlanGroup>());
 const[review,setReview]=useState(false);
 const groupsStart=useRef<HTMLDivElement>(null);
 const inFlight=useRef(false);
 const attempt=useRef({selection:'',key:''});
 const writable=plan.status==='ready'&&plan.can_apply&&!!plan.version&&!expired;
 const additions=items.filter(item=>item.action==='create'&&eligible(plan,item));
 const selectedAll=additions.every(item=>selected.has(item.key));
 function toggle(groups:PlanGroup[],checked:boolean){
  setSelected(before=>{
   const next=new Map(before);
   for(const item of groups){if(checked)next.set(item.key,item);else next.delete(item.key);}
   return next;
  });
 }
 const apply=useMutation({
  mutationFn:()=>{
   const groups=[...selected.values()];
   if(!writable||!groups.length||groups.length>maxGroups||!groups.every(item=>eligible(plan,item)))throw new Error('所选记录已不可提交，请刷新后核对');
   const keys=groups.map(item=>item.key).sort();
   const selection=JSON.stringify(keys);
   // Keep the same key across risk challenges and ambiguous transport failures.
   if(attempt.current.selection!==selection)attempt.current={selection,key:crypto.randomUUID()};
   const json={version:plan.version,keys,confirm:true,confirm_risk:groups.some(item=>item.action!=='create'),idempotency_key:attempt.current.key};
   return confirmRisk((risk_confirmation?:string)=>{
    if(!(Date.parse(plan.expires_at??'')>Date.now()))throw new Error('预览已过期，请重新采集');
    return api<QueuedPlan>(planPath(plan.id)+'/apply',{method:'POST',json:{...json,risk_confirmation}});
   });
  },onError:report,onSettled:()=>{inFlight.current=false;},
 });
 function submit(){
  if(inFlight.current)return;
  inFlight.current=true;
  apply.mutate(undefined,{onSuccess:({job_id})=>navigate('/jobs/'+encodeURIComponent(job_id))});
 }
 return <section className="card">
  <div className="card-header"><h2>分组差异</h2><span className="sub">展开记录可对照值、TTL 和线路</span></div>
  <div className="plan-filters" role="group" aria-label="差异分类">
   <Button aria-pressed={!kind} onClick={()=>onKind()}>全部 {sumGroups(plan)}</Button>
   {kinds.map(k=><Button key={k} aria-pressed={kind===k} onClick={()=>onKind(k)}>{groupKinds[k]} {plan.summary?.[k]??0}</Button>)}
  </div>
  {writable&&<div className="plan-selection">
   <span role="status">跨页已选 {selected.size} 组</span>
   {additions.length>0&&<Button disabled={loading} onClick={()=>toggle(additions,!selectedAll)}>{selectedAll?'取消本页新增':'选择本页新增'}</Button>}
   <Button disabled={!selected.size} onClick={()=>setSelected(new Map())}>清空选择</Button>
   <Button variant="primary" disabled={loading||!selected.size||selected.size>maxGroups} onClick={()=>{apply.reset();setReview(true);}}>核对写入范围</Button>
   {selected.size>maxGroups&&<span role="alert">单次最多选择 {maxGroups} 组，请减少选择。</span>}
  </div>}
  <div className="plan-group-list" role="group" aria-label="差异记录组" aria-busy={loading} ref={groupsStart} tabIndex={-1}>
   {loading?<InlinePending>正在读取分组</InlinePending>:<>
    {items.length?items.map(item=><GroupRow key={item.key} item={item} selected={selected.has(item.key)} onSelect={writable&&eligible(plan,item)?checked=>toggle([item],checked):undefined}/>):<EmptyState title="没有符合条件的记录组"/>}
    <Pagination page={page} pageSize={pageSize} total={total} onPage={onPage} startRef={groupsStart}/>
   </>}
  </div>
  {review&&writable&&<Review plan={plan} targetAccount={targetAccount} selected={selected} onClose={()=>setReview(false)} pending={apply.isPending} error={apply.error} submit={submit} report={report}/>}
  {riskDialog}
 </section>;
}

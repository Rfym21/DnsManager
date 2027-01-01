import {useEffect,useRef,useState} from 'react';
import {keepPreviousData,useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {Camera,GitCompare,RefreshCw,Settings2} from 'lucide-react';
import {Link,useNavigate,useSearchParams} from 'react-router-dom';
import {toast} from 'sonner';
import {Badge,Button,Confirm,Drawer,EmptyState,ErrorState,Field,InlinePending,PageHeader,Pagination} from '../components/ui';
import {api,formatTime,queryString} from '../lib/api';
import {useAuth} from '../lib/context';
import type {Domain,Job,List} from '../lib/types';
import type {Schemas} from '../generated/contracts';
import {planLink} from '../lib/dns-plans';
import './snapshots.css';

type Snapshot=Schemas['HistorySnapshot'];
type Policy=Schemas['SnapshotPolicy'];
type Alert=Schemas['SnapshotAlert'];
type Group=Alert|Schemas['SnapshotDiff'];
type Timeline=Schemas['SnapshotTimeline'];
type PolicyInput=Schemas['post_api_v1_domains_id_snapshots_policyRequest'];
type IgnoreInput=Schemas['post_api_v1_domains_id_snapshots_ignoreRequest'];
type DialogState={kind:'baseline'|'restore';snapshot:Snapshot;version:number}|{kind:'policy';policy:Policy}|{kind:'ignore';alert:Alert}|{kind:'diff';from:string;to:string;label:string};
type Action={path:string;body:unknown;success?:string};
type FormProps<Input>={pending:boolean;error:unknown;close:()=>void;save:(body:Input)=>void};
const pageSize=20;
const sourceLabel:Record<string,string>={manual:'手动采集',scheduled:'定期采集',plan:'计划采集',verify:'执行核对',history:'历史采集',restore:'恢复预览'};
const publicLabel:Record<string,string>={unchecked:'未检查',matched:'已一致',pending:'暂未传播',expected:'预期差异',mismatch:'解析不一致',error:'查询失败'};
const changeLabel:Record<string,string>={modified:'修改',added:'新增',removed:'移除'};
const alertLabel:Record<string,string>={open:'待处理',accepted:'已接受',recovered:'已恢复'};
const jobLabel:Record<string,string>={running:'正在采集',queued:'等待采集',retry:'等待重试',succeeded:'采集成功',failed:'采集失败',cancelled:'已取消采集',partial:'部分完成',unknown:'结果未知',skipped:'已跳过'};
const active=(state?:string)=>!state||['queued','running','retry'].includes(state);
const future=(value:string)=>Date.parse(value)>Date.now();
const localDate=(value:Date)=>new Date(value.getTime()-value.getTimezoneOffset()*60000).toISOString().slice(0,16);
const domainTitle=(domain:Domain)=>[domain.name,domain.provider,domain.account_id].join(' · ');

function GroupStatus({group}:{group:Group}){
  const status=group.public_status;
  return <div className="toolbar-group">
    <Badge tone={group.source==='known'?'success':'warning'}>{group.source==='known'?'匹配已知写入':'来源待确认'}</Badge>
    <span className="sub">公开解析</span>
    <Badge tone={status==='matched'?'success':status==='mismatch'||status==='error'?'error':status==='pending'?'warning':'neutral'}>{publicLabel[status]??'未检查'}</Badge>
  </div>;
}

function GroupTitle({group}:{group:Group}){
  return <div className="toolbar-group"><strong className="mono">{group.name}</strong><span className="record-type">{group.type}</span><small>{group.line||'默认线路'}</small></div>;
}

function DiffDrawer({path,dialog,close}:{path:string;dialog:Extract<DialogState,{kind:'diff'}>;close:()=>void}){
  const [page,setPage]=useState(1);
  const url=path+'/diff'+queryString({from:dialog.from,to:dialog.to,page,page_size:pageSize});
  const query=useQuery({queryKey:['snapshotDiff',url],queryFn:({signal})=>api<Schemas['SnapshotDiffPage']>(url,{signal,cache:'no-store'}),retry:false,gcTime:0,staleTime:0});
  const rows=query.data?.items??[];
  return <Drawer open onClose={close} title="云端配置差异" description={dialog.label+'。公开解析仅展示采集时的观察结果，敏感值已脱敏。'}>
    {query.isFetching?<InlinePending>正在对比快照</InlinePending>:query.error?<ErrorState error={query.error} retry={()=>query.refetch()}/>:<>
      {!rows.length&&<EmptyState title="没有配置变化"/>}
      {rows.map(group=><article className="snapshot-change" key={group.key}>
        <GroupTitle group={group}/>
        <div className="toolbar-group"><Badge tone={group.change==='removed'?'error':'warning'}>{changeLabel[group.change]??'变化'}</Badge><GroupStatus group={group}/></div>
        <dl className="snapshot-values">{(['before','after'] as const).map(side=><div key={side}>
          <dt>{side==='before'?'变化前':'变化后'}</dt>
          <dd>{group[side]?.length?group[side].map((value,i)=><code key={i}>{value}</code>):'无记录'}</dd>
        </div>)}</dl>
      </article>)}
      <Pagination page={page} total={query.data?.pagination?.total} pageSize={pageSize} onPage={setPage} resetDrawer/>
    </>}
  </Drawer>;
}

function PolicyDrawer({policy,error,pending,close,save}:FormProps<PolicyInput>&{policy:Policy}){
  const [cutoff]=useState(()=>localDate(new Date(Date.now()+30*86400000)));
  const [initialMute]=useState(()=>future(policy.mute_until)?localDate(new Date(policy.mute_until)):'');
  return <Drawer open onClose={close} title="采集与通知设置" description="只修改本域的采集策略。暂停采集后保留完整基线和未处理事件。">
    <form onSubmit={e=>{
      e.preventDefault();
      const data=new FormData(e.currentTarget);
      const mute=String(data.get('mute_until')??'');
      const until=mute===initialMute&&mute?policy.mute_until:mute?new Date(mute).toISOString():'';
      save({version:policy.version,enabled:data.has('enabled'),notify:data.has('notify'),doh:data.has('doh'),interval_hours:Number(data.get('interval_hours')),retention_days:Number(data.get('retention_days')),mute_until:until});
    }}>
      <label className="check-field"><input name="enabled" type="checkbox" defaultChecked={policy.enabled}/>启用定期采集</label>
      <div className="field-row">
        <Field label="采集间隔（小时）" help="1 至 168 小时"><input name="interval_hours" required type="number" min={1} max={168} defaultValue={policy.interval_hours}/></Field>
        <Field label="保留天数" help="1 至 3650 天，引用版本受保护"><input name="retention_days" required type="number" min={1} max={3650} defaultValue={policy.retention_days}/></Field>
      </div>
      <label className="check-field"><input name="notify" type="checkbox" defaultChecked={policy.notify}/>发送变化与恢复通知</label>
      <label className="check-field"><input name="doh" type="checkbox" defaultChecked={policy.doh}/>使用 DoH 检查公开解析</label>
      <p className="sub snapshot-note">开启后，手动和定期采集会将变化记录的查询名称与类型发送到 dns.google。内部域名请保持关闭。</p>
      <Field label="全域静默至" help="使用本地时间，最长 30 天。留空取消静默。"><input name="mute_until" type="datetime-local" max={cutoff} defaultValue={initialMute}/></Field>
      {!!error&&<ErrorState inline error={error}/>}
      <div className="form-actions"><Button disabled={pending} onClick={close}>取消</Button><Button type="submit" variant="primary" pending={pending}>保存设置</Button></div>
    </form>
  </Drawer>;
}

function IgnoreDrawer({alert,error,pending,close,save}:FormProps<IgnoreInput>&{alert:Alert}){
  const [muted]=useState(()=>future(alert.ignore_until));
  return <Drawer open onClose={close} title="忽略告警" description="只暂停这一组变化的通知。到期自动恢复提醒，保留基线和 DNS 配置。">
    <GroupTitle group={alert}/>
    {muted&&<p className="sub">已忽略至 {formatTime(alert.ignore_until)}</p>}
    <form className="snapshot-ignore" onSubmit={e=>{
      e.preventDefault();
      const hours=Number(new FormData(e.currentTarget).get('hours'));
      save({alert_id:alert.id,until:hours?new Date(Date.now()+hours*3600000).toISOString():''});
    }}>
      <Field label="从现在起忽略"><select name="hours" defaultValue={muted?'0':'1'}>
        {muted&&<option value="0">取消忽略</option>}<option value="1">1 小时</option><option value="6">6 小时</option><option value="24">1 天</option><option value="168">7 天</option>
      </select></Field>
      {!!error&&<ErrorState inline error={error}/>}
      <div className="form-actions"><Button onClick={close} disabled={pending}>取消</Button><Button type="submit" variant="primary" pending={pending}>保存忽略规则</Button></div>
    </form>
  </Drawer>;
}

function Alerts({alerts,manage,open}:{alerts:Alert[];manage:boolean;open:(d:DialogState)=>void}){
  const [all,setAll]=useState(false);
  const [showClosed,setShowClosed]=useState(false);
  const pending=alerts.filter(item=>item.status==='open');
  const visible=showClosed?alerts:pending;
  return <section className="card">
    <div className="card-header"><h2>配置变更告警 · 待处理 {pending.length}</h2>
      <label className="snapshot-check"><input type="checkbox" checked={showClosed} onChange={e=>setShowClosed(e.target.checked)}/>包含已结束</label>
    </div>
    {!visible.length&&<p>没有匹配的告警。设定基线后，后续采集将跟踪云端配置的变化。</p>}
    {visible.slice(0,all?visible.length:5).map(alert=>{
      const muted=alert.status==='open'&&future(alert.ignore_until);
      return <article className="snapshot-entry" key={alert.id}>
        <div className="snapshot-meta">
          <GroupTitle group={alert}/>
          <GroupStatus group={alert}/>
          <small>发现于 {formatTime(alert.opened_at)}{alert.closed_at&&' · 结束于 '+formatTime(alert.closed_at)} · {alert.notified?'通知已入队':'通知未入队'}{muted&&' · 忽略至 '+formatTime(alert.ignore_until)}</small>
        </div>
        <div className="toolbar-group">
          <Badge tone={alert.status==='open'?'warning':'success'}>{alertLabel[alert.status]??alert.status}</Badge>
          {alert.baseline_id&&alert.snapshot_id&&<Button onClick={()=>open({kind:'diff',from:alert.baseline_id,to:alert.snapshot_id,label:'基线与本次采集的全部变化'})}>查看差异</Button>}
          {manage&&alert.status==='open'&&<Button onClick={()=>open({kind:'ignore',alert})}>{muted?'调整忽略规则':'忽略告警'}</Button>}
        </div>
      </article>;
    })}
    {visible.length>5&&<Button variant="ghost" onClick={()=>setAll(!all)}>{all?'收起':'展开 '+visible.length+' 条告警'}</Button>}
    {alerts.length>=100&&<p>仅列出最近 100 条，待处理告警优先。</p>}
  </section>;
}

function versionTitle(data:Timeline,id:string){
  const item=data.items?.find(row=>row.id===id);
  return item?'版本 '+item.generation:id.slice(0,8);
}

function SnapshotHistory({domain}:{domain:Domain}){
  const base='/domains/'+encodeURIComponent(domain.id);
  const path=base+'/snapshots';
  const client=useQueryClient();
  const navigate=useNavigate();
  const startRef=useRef<HTMLHeadingElement>(null);
  const [page,setPage]=useState(1);
  const [selected,setSelected]=useState<Snapshot[]>([]);
  const [dialog,setDialog]=useState<DialogState>();
  const [jobID,setJobID]=useState('');
  const timeline=useQuery({queryKey:['snapshots',path,page],queryFn:({signal})=>api<Timeline>(path+queryString({page,page_size:pageSize}),{signal,cache:'no-store'}),retry:false,gcTime:0,staleTime:0,
    placeholderData:keepPreviousData,
    refetchInterval:q=>!q.state.error&&q.state.data?.items?.some(item=>item.status==='collecting')?5000:false});
  const job=useQuery({queryKey:['snapshotJob',jobID],queryFn:({signal})=>api<{job:Job}>('/jobs/'+encodeURIComponent(jobID),{signal,cache:'no-store'}),enabled:!!jobID,gcTime:0,retry:false,
    refetchInterval:q=>!q.state.error&&active(q.state.data?.job.state)?2000:false});
  const state=job.data?.job.state;
  useEffect(()=>{
    if(jobID&&state&&!active(state))void client.invalidateQueries({queryKey:['snapshots',path]});
  },[client,path,state,jobID]);
  const mutation=useMutation({mutationFn:(action:Action)=>api<{plan_id?:string;job_id?:string}>(action.path,{method:'POST',json:action.body})});
  function open(next:DialogState){mutation.reset();setDialog(next);}
  function close(){if(!mutation.isPending){mutation.reset();setDialog(undefined);}}
  function submit(action:Action){
    mutation.mutate(action,{onSuccess:result=>{
      setDialog(undefined);
      if(result.plan_id){navigate(planLink(result.plan_id));return;}
      if(result.job_id){setJobID(result.job_id);setPage(1);return;}
      if(action.success)toast.success(action.success);
      void timeline.refetch();
    }});
  }
  if(timeline.error)return <ErrorState error={timeline.error} retry={()=>timeline.refetch()}/>;
  const data=timeline.data;
  if(!data)return <InlinePending>正在读取快照</InlinePending>;
  const policy=data.policy;
  const baseline=policy.baseline_id;
  const paging=timeline.isPlaceholderData;
  const rows=paging?[]:data.items??[];
  const busy=mutation.isPending;
  const running=!!jobID&&active(state)&&!job.error;
  const form={pending:busy,error:mutation.error,close};
  const compare=(from:string,to:string,label:string)=>open({kind:'diff',from,to,label});
  return <>
    <section className="card">
      <div className="card-header">
        <div className="toolbar-group"><h2>采集与通知</h2><Badge tone={policy.enabled?'success':'neutral'}>{policy.enabled?'每 '+policy.interval_hours+' 小时采集':'定期采集已关闭'}</Badge></div>
        <div className="toolbar-group">
          <Button pending={timeline.isFetching} disabled={busy} onClick={()=>timeline.refetch()}><RefreshCw size={15}/>刷新</Button>
          {data.can_manage&&<>
            <Button disabled={busy} onClick={()=>open({kind:'policy',policy})}><Settings2 size={15}/>采集与通知设置</Button>
            <Button variant="primary" pending={running||busy&&!dialog} onClick={()=>submit({path,body:{}})}><Camera size={15}/>手动采集</Button>
          </>}
        </div>
      </div>
      <div className="toolbar-group">
        <span>基线 · {baseline?versionTitle(data,baseline):'未设置'}</span>
        {baseline&&data.latest_id&&baseline!==data.latest_id&&<Button onClick={()=>compare(baseline,data.latest_id,'基线与最新完整快照')}>对比最新快照</Button>}
        <span>保留 {policy.retention_days} 天</span><span>通知{policy.notify?'已开启':'已关闭'}</span><span>公开解析检查{policy.doh?'已开启':'已关闭'}</span>
      </div>
      {policy.enabled&&policy.next_run_at&&<p>下次采集 {formatTime(policy.next_run_at)}</p>}
      {future(policy.mute_until)&&<p>全域静默至 {formatTime(policy.mute_until)}</p>}
      {policy.last_error&&<p className="snapshot-warning" role="alert">{policy.last_error}</p>}
      {!dialog&&mutation.error&&<ErrorState inline error={mutation.error}/>}
      {jobID&&<div className="toolbar-group snapshot-job" role="status"><Badge tone={state}>{job.error?'无法读取任务':jobLabel[state??'queued']??state}</Badge><Link to={'/jobs/'+encodeURIComponent(jobID)}>查看采集任务</Link></div>}
      {job.error&&<ErrorState inline error={job.error} retry={()=>job.refetch()}/>}
    </section>
    <Alerts alerts={data.alerts??[]} manage={data.can_manage} open={open}/>
    <section className="card snapshot-timeline" aria-busy={paging}>
      <div className="card-header">
        <div><h2 ref={startRef} tabIndex={-1}>快照时间线</h2><p>勾选两个完整版本，按采集顺序比较。可以跨页选择。</p></div>
        <div className="toolbar-group">
          {!!selected.length&&<Button variant="ghost" onClick={()=>setSelected([])}>清空选择</Button>}
          <Button disabled={selected.length!==2} onClick={()=>compare(selected[0].id,selected[1].id,'版本 '+selected[0].generation+' 至版本 '+selected[1].generation)}><GitCompare size={16}/>对比两版</Button>
        </div>
      </div>
      {!!selected.length&&<p aria-live="polite">已选 {selected.map(item=>'版本 '+item.generation).join('、')}</p>}
      {paging?<InlinePending>正在读取快照</InlinePending>:!rows.length&&<EmptyState title="还没有快照" description={data.can_manage?'手动采集一次，确认结果后可设为基线。':'请管理员在本域采集快照。'}/>}
      {rows.map(item=>{
        const complete=item.status==='complete';
        const checked=selected.some(value=>value.id===item.id);
        const latest=item.id===data.latest_id;
        return <article className="snapshot-entry" key={item.id}>
          <div className="snapshot-meta">
            <div className="toolbar-group">
              {complete?<label className="snapshot-check">
                <input type="checkbox" aria-label={'选择版本 '+item.generation} checked={checked} disabled={selected.length===2&&!checked} onChange={()=>setSelected(checked?selected.filter(v=>v.id!==item.id):[...selected,item].sort((a,b)=>a.generation-b.generation))}/>
                <strong>版本 {item.generation}</strong>
              </label>:<strong>版本 {item.generation}</strong>}
              <Badge tone={complete?'success':item.status==='collecting'?'warning':'error'}>{complete?'完整':item.status==='collecting'?'采集中':'不完整'}</Badge>
              {item.id===baseline&&<Badge>当前基线</Badge>}{latest&&<Badge>最新完整</Badge>}
            </div>
            <span>{formatTime(item.completed_at||item.created_at)} · {sourceLabel[item.source]??item.source}</span>
            <small>{item.record_count} 条记录 · {item.page_count} 页 · {(item.size_bytes/1024).toFixed(1)} KiB</small>
          </div>
          {complete&&<div className="toolbar-group">
            {data.can_manage&&latest&&item.record_count>0&&item.id!==baseline&&<Button onClick={()=>open({kind:'baseline',snapshot:item,version:policy.version})}>设为基线</Button>}
            {data.can_restore&&item.record_count>0&&<Button aria-label={'从版本 '+item.generation+' 生成恢复预览'} onClick={()=>open({kind:'restore',snapshot:item,version:policy.version})}>恢复预览</Button>}
          </div>}
        </article>;
      })}
      {!paging&&<Pagination page={page} total={data.pagination?.total} pageSize={pageSize} onPage={setPage} startRef={startRef}/>}
    </section>
    {dialog?.kind==='diff'&&<DiffDrawer dialog={dialog} path={path} close={close}/>}
    {dialog?.kind==='policy'&&data.can_manage&&<PolicyDrawer {...form} policy={dialog.policy} save={body=>submit({path:path+'/policy',body,success:'采集与通知设置已保存'})}/>}
    {dialog?.kind==='ignore'&&data.can_manage&&<IgnoreDrawer {...form} alert={dialog.alert} save={body=>submit({path:path+'/ignore',body,success:'忽略规则已更新'})}/>}
    {dialog?.kind==='baseline'&&data.can_manage&&<Confirm open onClose={close} pending={busy} error={mutation.error} title="接受新基线" description={domainTitle(domain)+' 将使用版本 '+dialog.snapshot.generation+' 作为基线。此操作会将该域未关闭的告警标记为已接受，DNS 记录保持原样。'} onConfirm={()=>submit({path:base+'/baselines',body:{snapshot_id:dialog.snapshot.id,generation:dialog.snapshot.generation,version:dialog.version},success:'已接受新基线'})}/>}
    {dialog?.kind==='restore'&&data.can_restore&&<Confirm open onClose={close} pending={busy} error={mutation.error} title="生成恢复预览" description={'重新采集 '+domainTitle(domain)+' 并与版本 '+dialog.snapshot.generation+' 对比。仅生成计划，后加记录不会自动删除。写入须在计划页另行确认。'} onConfirm={()=>submit({path:'/dns-plans',body:{mode:'restore',source_snapshot_id:dialog.snapshot.id,target_domain_id:domain.id}})}/>}
  </>;
}

export default function Snapshots(){
  const {session,loading}=useAuth();
  const [params,setParams]=useSearchParams();
  const id=params.get('domainId')??'';
  const domains=useQuery({queryKey:['snapshotDomains',session?.user.id],queryFn:({signal})=>api<List<Domain>>('/domains',{signal,cache:'no-store'}),enabled:!!session&&!session.domain_id,retry:false,gcTime:0,staleTime:0});
  if(loading)return <InlinePending/>;
  if(!session||session.domain_id)return <EmptyState title="单域登录无法查看快照"/>;
  const options=(domains.data?.items??[]).filter(d=>d.permissions?.includes('dns:read')&&!d.permissions.includes('dns:restricted'));
  const domain=options.find(d=>d.id===id);
  return <div className="snapshots-page">
    <PageHeader title="快照与异常变更" description="按托管账户保存完整版本，区分云端配置变化与公开解析差异。"/>
    {domains.isPending?<InlinePending/>:domains.error?<ErrorState error={domains.error} retry={()=>domains.refetch()}/>:<>
      <div className="snapshot-domain">
        <Field label="托管域名" showSelection><select value={domain?.id??''} onChange={e=>setParams(e.target.value?{domainId:e.target.value}:{})}>
          <option value="">选择域名与账户</option>{options.map(d=><option key={d.id} value={d.id}>{domainTitle(d)}</option>)}
        </select></Field>
        {domain&&<div className="toolbar-group"><Link to={'/domains/'+encodeURIComponent(domain.id)}>解析记录</Link>{!domain.hidden&&<Link to={'/topology?domainId='+encodeURIComponent(domain.id)}>查看拓扑</Link>}</div>}
      </div>
      {domain?<SnapshotHistory key={domain.id} domain={domain}/>:<EmptyState title={id||!options.length?'没有可访问的托管域名':'请选择托管域名'} description="查看快照需要整域读取权限。"/>}
    </>}
  </div>;
}

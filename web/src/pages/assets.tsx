import {useRef,useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {Plus,RefreshCw} from 'lucide-react';
import {toast} from 'sonner';
import {apiOperation} from '../lib/api';
import type {AssetItem,AssetProfile} from '../lib/asset-bills';
import {useAuth} from '../lib/context';
import {Badge,Button,Confirm,Drawer,EmptyState,ErrorState,Field,LoadingBoundary,PageHeader,Pagination} from '../components/ui';
import {AssetBills} from './asset-bills';
import './assets.css';

const renewals:Record<AssetProfile['renewal'],string>={manual:'手动续费',automatic:'注册商自动续费',none:'不续费'};
const blank:AssetProfile={name:'',registrar:'',owner:'',expires_on:'',renewal:'manual',currency:'',version:0};
const pageSize=25;

export default function AssetsPage(){
  const {session,loading}=useAuth();
  if(loading)return <LoadingBoundary pending><div/></LoadingBoundary>;
  if(session?.user.role!=='admin'||session.domain_id)return <EmptyState title="需要管理员权限" description="请使用完整管理员会话查看资产和费用。"/>;
  return <Ledger key={session.user.id} user={session.user.id}/>;
}

function Ledger({user}:{user:string}){
  const client=useQueryClient();
  const [billing,setBilling]=useState(false);
  const [editing,setEditing]=useState<AssetItem|null>();
  const [newBill,setNewBill]=useState<AssetItem>();
  const [search,setSearch]=useState('');
  const [page,setPage]=useState(1);
  const startRef=useRef<HTMLTableElement>(null);
  const [toggle,setToggle]=useState<boolean>();
  const query=useQuery({queryKey:['assets',user],gcTime:0,queryFn:({signal})=>apiOperation('get_api_v1_assets',{params:{},signal})});
  const invalidate=()=>client.invalidateQueries({queryKey:['assets',user]});
  const reminders=useMutation({mutationFn:(enabled:boolean)=>apiOperation('put_api_v1_assets_reminders',{params:{},json:{enabled}}),
    onSuccess:()=>{setToggle(undefined);void invalidate();}});
  const assets=query.data?.items??[];
  const registered=assets.filter(item=>item.version>0);
  const filtered=assets.filter(v=>[v.name,v.owner,v.registrar,...v.sources.map(s=>s.zone)].some(field=>field.toLowerCase().includes(search.toLowerCase().trim())));
  const current=Math.min(page,Math.max(1,Math.ceil(filtered.length/pageSize)));
  const enabled=query.data?.reminders_enabled;
  return <>
    <PageHeader title="资产与成本" description="同一注册域合并所有托管账户和子域。账单只用来核对费用，系统不会发起支付。" action={
      <Button aria-label="刷新资产与账单" pending={query.isFetching} onClick={invalidate}><RefreshCw size={16}/>刷新</Button>}/>
    <LoadingBoundary pending={query.isPending} error={query.error} retry={()=>query.refetch()}>
      {query.data&&!query.error&&<>
        <div className="tabs" role="group" aria-label="资产视图">
          <button className={'tab'+(!billing?' active':'')} aria-pressed={!billing} onClick={()=>{setBilling(false);setNewBill(undefined);}}>域名资产</button>
          <button className={'tab'+(billing?' active':'')} aria-pressed={billing} onClick={()=>setBilling(true)}>续费账单</button>
        </div>
        {billing?<>
          <div className="toolbar asset-tools">
            <div className="toolbar-group"><Badge tone={enabled?'success':'neutral'}>提醒已{enabled?'启用':'暂停'}</Badge><span className="sub">同一笔未付清的账单只提醒一次。</span></div>
            <Button onClick={()=>{reminders.reset();setToggle(!enabled);}}>{enabled?'暂停提醒':'启用提醒'}</Button>
          </div>
          <AssetBills assets={registered} user={user} initial={newBill} clearInitial={()=>setNewBill(undefined)}/>
          <Confirm open={toggle!==undefined} title={toggle?'启用账单提醒':'暂停账单提醒'}
            description={toggle?'到达提醒日后，系统会向匹配的通知渠道发送核对提示。已过提醒日的未付清账单也会补发，不包含金额或联系人。':'停止生成新的提醒。已进入通知队列的消息仍会发送，账单资料保留。'}
            pending={reminders.isPending} error={reminders.error} onClose={()=>setToggle(undefined)} onConfirm={()=>toggle!==undefined&&reminders.mutate(toggle)}/>
        </>:<>
          <div className="toolbar asset-tools">
            <div className="toolbar-group"><input className="search" aria-label="搜索资产" placeholder="域名、注册商或负责人" value={search} onChange={e=>{setSearch(e.target.value);setPage(1);}}/>
              <span className="sub">已登记 {registered.length} · 待确认 {assets.length-registered.length}</span></div>
            <Button variant="primary" onClick={()=>setEditing(null)}><Plus size={16}/>登记资产</Button>
          </div>
          <div className="table-card"><div className="table-scroll"><table ref={startRef} tabIndex={-1} className="responsive-table" aria-label="域名资产"><thead><tr>
            <th>注册域 / 托管来源</th><th>注册商</th><th>负责人</th><th>到期日</th><th>续费方式</th><th>币种</th><th>操作</th>
          </tr></thead><tbody>{filtered.slice((current-1)*pageSize,current*pageSize).map(v=><tr key={v.name}>
            <td className="row-title"><strong>{v.name}</strong><span className="cell-secondary">{v.sources.length} 个托管实例 · {v.version?'已登记':'待确认'}</span></td>
            <td data-label="注册商">{v.registrar||'—'}</td><td data-label="负责人">{v.owner||'—'}</td><td data-label="到期日">{v.expires_on||'—'}</td><td data-label="续费方式">{v.version?renewals[v.renewal]:'—'}</td><td data-label="币种">{v.currency||'—'}</td>
            <td className="row-actions"><div className="actions"><Button onClick={()=>setEditing(v)}>{v.version?'编辑':'确认资料'}</Button>
              {v.version>0&&<Button onClick={()=>{setNewBill(v);setBilling(true);}}>记账</Button>}</div></td>
          </tr>)}</tbody></table></div>
          {!filtered.length&&<EmptyState title={search?'没有匹配的资产':'还没有域名资产'} description={search?'请尝试其他关键词。':'可以手动登记注册域。已接入的托管域会自动出现在这里，确认资料后即可记账。'}/>}
          {filtered.length>pageSize&&<Pagination page={current} total={filtered.length} pageSize={pageSize} onPage={setPage} startRef={startRef}/>}
          </div>
          {editing!==undefined&&<AssetEditor item={editing} onClose={()=>setEditing(undefined)} onSaved={invalidate}/>}
        </>}
      </>}
    </LoadingBoundary>
  </>;
}

function AssetEditor({item,onClose,onSaved}:{item:AssetItem|null;onClose:()=>void;onSaved:()=>Promise<void>}){
  const [form,setForm]=useState<AssetProfile>(()=>{
    const {name,registrar,owner,expires_on,renewal,currency,version}=item??blank;
    return {name,registrar,owner,expires_on,renewal,currency,version};
  });
  const save=useMutation({mutationFn:()=>apiOperation('put_api_v1_assets',{params:{},json:form}),onSuccess:()=>{toast.success('资产资料已保存');onClose();void onSaved();}});
  return <Drawer open onClose={onClose} title={item?.version?'编辑资产':'登记资产'} description="仅修改资产台账。托管平台的到期日和自动续费设置保持不变。">
    <form onSubmit={e=>{e.preventDefault();save.mutate();}}>
      <Field label="注册域名"><input required readOnly={!!item} placeholder="example.test" value={form.name} onChange={e=>setForm({...form,name:e.target.value})}/></Field>
      <div className="field-row">
        <Field label="注册商"><input required value={form.registrar} onChange={e=>setForm({...form,registrar:e.target.value})}/></Field>
        <Field label="负责人"><input required value={form.owner} onChange={e=>setForm({...form,owner:e.target.value})}/></Field>
        <Field label="到期日" help="未知可留空。来源不一致时请手工核对。"><input type="date" value={form.expires_on} onChange={e=>setForm({...form,expires_on:e.target.value})}/></Field>
        <Field label="默认账单币种"><input required placeholder="CNY" maxLength={3} value={form.currency} onChange={e=>setForm({...form,currency:e.target.value.toUpperCase()})}/></Field>
      </div>
      <Field label="续费方式"><select value={form.renewal} onChange={e=>setForm({...form,renewal:e.target.value as AssetProfile['renewal']})}>{Object.entries(renewals).map(([key,title])=><option key={key} value={key}>{title}</option>)}</select></Field>
      {item&&[item.sources,item.observed].map((list,index)=>list.length>0&&<div className="card" key={index}>
        <h3>{index?'首次登记的来源':'当前托管来源'}</h3>
        {list.map(source=><p key={source.domain_id}><strong>{source.zone}</strong> · {source.provider} / {source.account} · {source.expires_on||'到期日未知'} {!source.active&&'（已移除）'}
          {source.expires_on&&source.expires_on!==form.expires_on&&<Button variant="ghost" onClick={()=>setForm({...form,expires_on:source.expires_on})}>采用此日期</Button>}</p>)}
      </div>)}
      {save.error&&<ErrorState error={save.error} inline/>}
      <div className="form-actions"><Button onClick={onClose}>取消</Button><Button type="submit" variant="primary" pending={save.isPending}>保存资料</Button></div>
    </form>
  </Drawer>;
}

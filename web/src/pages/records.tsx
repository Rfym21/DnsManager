import {useListFilters} from '../lib/list-filters';
import {ListToolbar} from '../components/list-toolbar';
import {useBatchRisk} from '../components/batch-risk';
import {SnapshotLinks} from '../components/snapshot-links';
import {usePageSelection,useSelectionConfirmation} from '../lib/page-selection';
import {useRef,useState} from 'react';
import {BulkBar,SelectAll} from '../components/bulk-bar';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {Link,useNavigate,useParams} from 'react-router-dom';
import {Globe,Info,Link2,Pencil,SearchCheck,Plus,Trash2} from 'lucide-react';
import {toast} from 'sonner';
import {api,errorMessage,queryString} from '../lib/api';
import {absoluteName,validateRecord} from '../lib/records';
import {downloadRecords} from '../lib/record-files';
import {useAuth} from '../lib/context';
import {RecordAdvanced} from '../components/record-advanced';
import {RecordDetail} from '../components/record-detail';
import {RecordCheck} from '../components/record-check';
import {DomainDates} from '../components/domain-dates';
import type {DNSRecord,Domain,Job,RecordList} from '../lib/types';
import {Badge,Button,Confirm,CopyButton,Drawer,EmptyState,ErrorState,Field,IconButton,LoadingBoundary,PageHeader,Pagination} from '../components/ui';
import {recordTypes} from '../lib/batch-capabilities';
import './records.css';
const blank:DNSRecord={name:'',type:'A',value:'',ttl:300,line:'default',enabled:true,proxied:false};
function RecordPreview({form,editing,zone,sharedTTL}:{form:DNSRecord;editing?:DNSRecord|null;zone:string;sharedTTL:boolean}){
  const [markers,setMarkers]=useState(false);
  const isText=form.type==='TXT'||editing?.type==='TXT';
  function preview(value:string){
    return isText&&markers?value.replace(/ /g,'·').replace(/\t/g,'→').replace(/\r?\n/g,'↵\n'):value;
  }
  return <div className="change-preview">
    <h3>变更预览</h3>
    {isText&&<label className="check-field">
      <input type="checkbox" checked={markers} onChange={e=>setMarkers(e.target.checked)}/>显示空白符
    </label>}
    <p className="mono">{form.type} · {absoluteName(form.name,zone)} → <span className="record-value">{preview(form.value)||'（未填写）'}</span></p>
    {editing&&<p>原值 · <span className="mono record-value">{preview(editing.value)}</span></p>}
    <p>TTL {form.ttl===1?(sharedTTL?'保留现有值':'自动'):form.ttl+' 秒'} · {form.enabled?'已启用':'暂停'}</p>
  </div>;
}

export function RecordsPage(){
  const {confirmRisk, riskDialog} = useBatchRisk();
  const startRef=useRef<HTMLDivElement>(null);
  const {id=''}=useParams();
  const navigate=useNavigate();
  const client=useQueryClient();
  const {session}=useAuth();
  const {params,page,filter,setPage,clearFilters}=useListFilters(clearSelection);
  const search=params.get('search')??'';
  const type=params.get('type')??'';
  const domain=useQuery({queryKey:['domain',id],queryFn:({signal})=>api<Domain>(`/domains/${id}`,{signal})});
  const query=useQuery({queryKey:['records',id,params.toString()],queryFn:({signal})=>api<RecordList>(`/domains/${id}/records`+queryString({...Object.fromEntries(params),page,page_size:50}),{signal}),placeholderData:previous=>previous});
  const [editing,setEditing]=useState<DNSRecord|null|undefined>();
  const [form,setForm]=useState<DNSRecord>(blank);
  const [error,setError]=useState<unknown>();
  const [detailRecord,setDetailRecord]=useState<DNSRecord>();
  const [checking,setChecking]=useState<DNSRecord>();
  const [deleting,setDeleting]=useState<DNSRecord|null>(null);
  const capabilities=useQuery({queryKey:['capabilities',id],queryFn:({signal})=>api<{capabilities:Record<string,unknown>;lines:{id:string;name:string}[];min_ttl:number;proxy:boolean}>(`/domains/${id}/capabilities`,{signal})});
  const exportExcel=useMutation({
    mutationFn:async()=>{
      const r=await api<{content:string;filename:string}>('/domains/'+id+'/records-export'+queryString({...Object.fromEntries(params),page:undefined,page_size:undefined}));
      const url=URL.createObjectURL(new Blob([Uint8Array.from(atob(r.content),v=>v.charCodeAt(0))]));
      const a=document.createElement('a');
      a.href=url;
      a.download=r.filename;
      a.click();
      setTimeout(()=>URL.revokeObjectURL(url),1000);
    },
    onError:e=>toast.error(errorMessage(e)),
  });
  const exporting=useMutation({
    mutationFn:async()=>{
      const records:DNSRecord[]=[];
      for(let n=1;n<=100;n++){
        const response=await api<RecordList>(`/domains/${id}/records?page=${n}&page_size=100`);
        records.push(...response.items);
        const total=response.pagination?.total;
        if(!response.items.length||total!==undefined&&records.length>=total||response.items.length<100){
          downloadRecords(records,(domain.data?.name??'records')+'-all.json');
          return;
        }
      }
      throw new Error('超过10000条记录，请使用分页或筛选导出');
    },
    onError:e=>toast.error(errorMessage(e)),
  });
  const admin=session?.user.role==='admin'&&!session.domain_id;
  const canWrite=admin||session?.domain_id===id||domain.data?.permissions?.includes('dns:write')===true;
  const [selected,setSelected]=usePageSelection(canWrite&&!query.isPlaceholderData?query.data?.items:undefined);
  const selectableIds=query.data?.items.flatMap(row=>row.id?[row.id]:[])??[];
  const allSelected=selectableIds.length>0&&selectableIds.every(recordID=>selected.includes(recordID));
  function clearSelection(){setSelected([]);}
  const [binding,setBinding]=useState(false);
  const [bulkConfirm,setBulkConfirm]=useSelectionConfirmation(selected);
  const caps:Record<string,unknown>={...query.data?.capabilities,...capabilities.data?.capabilities,proxy:capabilities.data?.proxy??domain.data?.provider==='cloudflare'};
  const types=recordTypes(caps);
  const sharedTTL=caps.zone_ttl===true;
  const lines=capabilities.data?.lines??query.data?.lines??[];
  const filterLine=lines.find(line=>line.id===params.get('line'));
  const filters=[type,params.get('line'),params.get('enabled'),params.get('group_id')];
  const filtered=!!search||filters.some(Boolean);
  const save=useMutation({
    mutationFn:()=>{
      const record=form.type==='MX'?{...form,priority:form.priority??0}:form;
      const message=validateRecord(record);
      if(message)throw new Error(message);
      if(form.ttl!==1&&form.ttl<(capabilities.data?.min_ttl??1))throw new Error(`此平台的最小 TTL 为 ${capabilities.data?.min_ttl} 秒`);
      return api(`/domains/${id}/records${editing?.id?'/'+encodeURIComponent(editing.id):''}`,{method:editing?'PATCH':'POST',json:record});
    },
    onSuccess:()=>{client.invalidateQueries({queryKey:['records',id]});setEditing(undefined);toast.success('平台已接受解析变更');},
    onError:setError,
  });
  const remove=useMutation({
    mutationFn:(recordId:string)=>api(`/domains/${id}/records/${encodeURIComponent(recordId)}`,{method:'DELETE'}),
    onSuccess:()=>{setDeleting(null);client.invalidateQueries({queryKey:['records',id]});toast.success('解析记录已删除');},
    onError:e=>toast.error(errorMessage(e)),
  });
  const bulk=useMutation({
    mutationFn:(operation:string)=>confirmRisk(risk_confirmation=>api<{job:Job}>('/record-batches',{
      method:'POST',json:{risk_confirmation,domain_ids:[id],records:query.data?.items.filter(r=>r.id&&selected.includes(r.id)),operation},
    })),
    onSuccess:r=>{setBulkConfirm(undefined);setSelected([]);navigate(`/jobs/${r.job.id}`);},
    onError:e=>toast.error(errorMessage(e)),
  });
  function open(record:DNSRecord|null){
    setEditing(record);
    setForm(record?{...record}:{
      ...blank,ttl:sharedTTL?1:Math.max(blank.ttl,capabilities.data?.min_ttl??1),
      line:lines.find(l=>l.id==='default'||l.name==='默认')?.id??lines[0]?.id??'default',
    });
    setError(undefined);
  }

  return <>{riskDialog}
    <PageHeader title={domain.data?.name??'域名记录'} description="变更前查看记录值与范围，平台确认后更新状态。" action={<>{admin&&<Button pending={binding} onClick={async()=>{setBinding(true);try{const result=await api<{url:string}>(`/domains/${id}/login-links`,{method:'POST',json:{}});await navigator.clipboard.writeText(result.url);toast.success('临时登录链接已复制');}catch(e){toast.error(errorMessage(e));}finally{setBinding(false);}}}><Link2 size={16}/>登录链接</Button>}{canWrite&&<Button variant="primary" disabled={!capabilities.data} onClick={()=>open(null)}><Plus size={16}/>新增记录</Button>}</>}/>
    <div className="domain-context">
      <Link to="/domains">域名</Link><span>/</span><Globe size={17}/>
      <strong className="mono">{domain.data?.name}</strong><Badge>{domain.data?.provider}</Badge>
    </div>
    {capabilities.isError&&<ErrorState inline error={capabilities.error} retry={()=>capabilities.refetch()}/>}
    {domain.isError&&<ErrorState inline error={domain.error} retry={()=>domain.refetch()}/>}
    <div className="tabs">
      <button className="tab active" aria-current="page">解析记录</button>
      {!domain.isError&&<SnapshotLinks domain={domain.data} tabs/>}
      {admin&&<Link className="tab" to={'/audit?domain_id='+id}>变更日志</Link>}
      {admin&&domain.data?.provider==='cloudflare'&&<Link className="tab" to={'/cloudflare?domain_id='+id}>Cloudflare 增强</Link>}
      {session&&!session.domain_id&&session.user.role!=='domain'&&<Link className="tab" to={'/tools?domain_id='+id}>批量工具</Link>}
    </div>
    <ListToolbar label="筛选与排序" refresh={()=>query.refetch()} pending={query.isFetching}
      active={[...filters,params.get('sort'),params.get('order')==='desc']}
      search={<input type="search" className="search" aria-label="搜索主机或值" placeholder="搜索主机或值" value={search} onChange={e=>filter('search',e.target.value)}/>}
      actions={<>
        <Button pending={exportExcel.isPending} onClick={()=>exportExcel.mutate()}>导出 XLSX</Button>
        <Button pending={exporting.isPending} onClick={()=>exporting.mutate()}>导出全部记录</Button>
        <Button disabled={query.isPlaceholderData||!query.data?.items.length} onClick={()=>downloadRecords(query.data?.items??[],(domain.data?.name??"records")+"-page-"+page+".json")}>导出当前页</Button>
      </>}>
      <select aria-label="记录类型" value={type} onChange={e=>filter('type',e.target.value)}><option value="">全部类型</option>{types.map(t=><option key={t}>{t}</option>)}</select>
      <select aria-label="线路筛选" value={params.get('line')??''} onChange={e=>filter('line',e.target.value)}><option value="">全部线路</option>{lines.map(l=><option key={l.id} value={l.id}>{l.name}</option>)}</select>
      {!!caps.status&&<select aria-label="记录状态筛选" value={params.get('enabled')??''} onChange={e=>filter('enabled',e.target.value)}><option value="">全部状态</option><option value="true">已启用</option><option value="false">已暂停</option></select>}
      {!!caps.groups&&<input aria-label="记录分组筛选" placeholder="分组 ID" value={params.get('group_id')??''} onChange={e=>filter('group_id',e.target.value)}/>}
      {!!caps.sort&&<><select aria-label="记录排序" value={params.get('sort')??''} onChange={e=>filter('sort',e.target.value)}><option value="">平台默认排序</option><option value="name">主机名称</option><option value="type">记录类型</option><option value="ttl">TTL</option></select>
      <select aria-label="记录排序方向" value={params.get('order')??'asc'} onChange={e=>filter('order',e.target.value)}><option value="asc">升序</option><option value="desc">降序</option></select>
      </>}
    </ListToolbar>
    {filterLine&&<p className="field-selection">筛选线路 · {filterLine.name}</p>}
    {canWrite&&selected.length>0&&<BulkBar>
      <span>已选择当前页 {selected.length} 条</span>
      {caps.status!==false&&<>
        <Button onClick={()=>setBulkConfirm('enable')}>启用</Button>
        <Button onClick={()=>setBulkConfirm('disable')} disabled={caps.disable===false}>暂停</Button>
      </>}
      <Button variant="danger" onClick={()=>setBulkConfirm('delete')}>删除</Button>
      <Button variant="ghost" onClick={clearSelection}>清空选择</Button>
    </BulkBar>}
    <div ref={startRef} tabIndex={-1} role="region" aria-label="解析查询结果">
      <LoadingBoundary pending={query.isPending} error={query.error} hasData={!!query.data} retry={()=>query.refetch()}>
        <div className="table-card">
          <div className="table-scroll" hidden={!query.data?.items.length}>
            <table className="responsive-table record-table" aria-label="解析记录列表">
              <thead><tr>
                {canWrite&&<th scope="col" className="row-select"><label>
                  <SelectAll aria-label="选择当前页全部记录" disabled={query.isPlaceholderData||!selectableIds.length}
                    checked={allSelected} partial={selected.length>0&&!allSelected}
                    onChange={e=>setSelected(e.target.checked?selectableIds:[])}/>
                  <span className="mobile-label">全选本页</span>
                </label></th>}
                <th scope="col">类型</th><th scope="col">主机记录</th><th scope="col">记录值</th><th scope="col">线路</th><th scope="col">TTL</th><th scope="col">状态</th><th scope="col">操作</th>
              </tr></thead>
              <tbody>{query.data?.items.map((r,index)=><tr key={r.id??index}>
                {canWrite&&<td className="row-select"><label><input type="checkbox" aria-label={`选择 ${r.type} ${r.name}`} disabled={query.isPlaceholderData||!r.id} checked={!!r.id&&selected.includes(r.id)} onChange={e=>r.id&&setSelected(e.target.checked?[...selected,r.id]:selected.filter(i=>i!==r.id))}/></label></td>}
                <td className="record-kind"><span className="record-type">{r.type}</span></td>
                <td className="record-host mono">{r.name}</td>
                <td className="record-data"><div className="actions"><span className="mono cell-value record-value" title={r.value}>{r.value}</span><CopyButton value={r.value} label={`复制 ${r.name} 记录值`}/></div>{r.priority!==undefined&&<span className="cell-secondary">优先级 {r.priority}</span>}</td>
                <td className="record-line"><span className="mobile-label" aria-hidden="true">线路</span>{r.line??'默认'}</td>
                <td className="record-ttl mono"><span className="mobile-label" aria-hidden="true">TTL</span>{r.ttl===1?'自动':r.ttl}</td>
                <td className="record-state"><Badge tone={r.enabled?'success':'neutral'}>{r.enabled?'已启用':'已暂停'}</Badge>{r.proxied&&<span className="cell-secondary">平台代理</span>}</td>
                <td className="record-actions"><div className="actions" style={{justifyContent:'flex-end'}}>{r.id&&<IconButton label={`详情 ${r.type} ${r.name}`} onClick={()=>setDetailRecord(r)}><Info size={16}/></IconButton>}{r.id&&<IconButton label={`检测 ${r.type} ${r.name}`} onClick={()=>setChecking(r)}><SearchCheck size={16}/></IconButton>}{canWrite&&<><IconButton label={`编辑 ${r.type} ${r.name}`} onClick={()=>open(r)}><Pencil size={16}/></IconButton><IconButton label={`删除 ${r.type} ${r.name}`} onClick={()=>setDeleting(r)}><Trash2 size={16}/></IconButton></>}</div></td>
              </tr>)}</tbody>
            </table>
          </div>
          {query.data&&!query.data.items.length&&<EmptyState title={filtered?'没有匹配记录':'还没有解析记录'}
            description={filtered?'清除筛选，查看此域名全部解析记录。':canWrite?'为这个域名创建第一条解析。':'此域名下暂无可供查看的解析记录。'}
            action={filtered?<Button onClick={clearFilters}>清除筛选</Button>:canWrite?<Button disabled={!capabilities.data} onClick={()=>open(null)}>新增记录</Button>:undefined}/>}
          <Pagination startRef={startRef} page={page} total={query.data?.pagination?.total} onPage={setPage}/>
        </div>
      </LoadingBoundary>
    </div>
    {detailRecord&&<RecordDetail domainID={id} domainName={domain.data?.name??''} record={detailRecord} onClose={()=>setDetailRecord(undefined)}/>}
    {checking&&<RecordCheck domainID={id} domainName={domain.data?.name??''} record={checking} onClose={()=>setChecking(undefined)}/>}
    <RecordAdvanced id={id} caps={caps} canWrite={canWrite} selected={selected}/>
    <DomainDates id={id} canWrite={canWrite}/>
    <Drawer open={editing!==undefined} onClose={()=>!save.isPending&&setEditing(undefined)} title={editing?'编辑解析记录':'新增解析记录'} description={domain.data?.name} footer={<><Button onClick={()=>setEditing(undefined)} disabled={save.isPending}>取消</Button><Button variant="primary" pending={save.isPending} form="record-form" type="submit">确认保存</Button></>}>
      <form id="record-form" onSubmit={e=>{e.preventDefault();save.mutate();}}>{!!error&&<ErrorState inline error={error}/>}
        <div className="field-row"><Field label="记录类型"><select value={form.type} onChange={e=>setForm({...form,type:e.target.value,proxied:['A','AAAA','CNAME'].includes(e.target.value)&&form.proxied})}>{types.map(t=><option key={t}>{t}</option>)}</select></Field><Field label="主机记录" help="@ 表示根域名；支持相对名称与完整域名。"><input className="mono" required value={form.name} onChange={e=>setForm({...form,name:e.target.value})}/></Field></div>
        <Field label="记录值" help={form.type==='TXT'?'保留 TXT 内容中的引号与空格。':form.type==='SRV'?'格式：优先级 权重 端口 目标。':form.type==='CAA'?'格式：flags tag value，例如 0 issue "letsencrypt.org"。':undefined}><textarea className="mono" required value={form.value} onChange={e=>setForm({...form,value:e.target.value})}/></Field>
        <div className="field-row"><Field label="TTL（秒）" help={sharedTTL?'1 保留现有 TTL。指定秒数会修改此域名全部记录的 TTL。':'1 表示自动；其它取值由平台能力校验。'}><input type="number" min={1} max={2147483647} required value={form.ttl} onChange={e=>setForm({...form,ttl:Number(e.target.value)})}/></Field><Field label="线路" showSelection><select value={form.line??'default'} onChange={e=>setForm({...form,line:e.target.value})}>{(lines.length?lines:[{id:'default',name:'默认'}]).map(l=><option key={l.id} value={l.id}>{l.name}</option>)}</select></Field></div>
        {(form.type==='MX'||form.type==='SRV'&&!sharedTTL)&&<Field label="优先级"><input type="number" min={0} max={65535} required value={form.priority??0} onChange={e=>setForm({...form,priority:Number(e.target.value)})}/></Field>}
        {(form.type==='SRV'&&!sharedTTL||!!caps.weight)&&<Field label="权重"><input type="number" min={0} value={form.weight??0} onChange={e=>setForm({...form,weight:Number(e.target.value)})}/></Field>}
        {caps.remark!==0&&<Field label="备注"><input value={form.remark??''} onChange={e=>setForm({...form,remark:e.target.value})}/></Field>}
        {caps.disable!==false&&caps.status!==false&&<label className="check-field"><input type="checkbox" checked={form.enabled} onChange={e=>setForm({...form,enabled:e.target.checked})}/>启用解析记录</label>}
        {(!!caps.proxy||domain.data?.provider==='cloudflare')&&['A','AAAA','CNAME'].includes(form.type)&&<label className="check-field"><input type="checkbox" checked={form.proxied} onChange={e=>setForm({...form,proxied:e.target.checked})}/>启用 Cloudflare 代理</label>}
        <RecordPreview form={form} editing={editing} zone={domain.data?.name??''} sharedTTL={sharedTTL}/>
      </form>
    </Drawer>
    <Confirm open={!!deleting} onClose={()=>setDeleting(null)} title="删除解析记录"
      description={<>将从 DNS 平台删除 {deleting?.type} {deleting?.name} → <span className="mono record-value">{deleting?.value}</span>，请确认服务已不再依赖此记录。</>}
      danger pending={remove.isPending} onConfirm={()=>deleting?.id&&remove.mutate(deleting.id)}/>
    <Confirm open={!!bulkConfirm} onClose={()=>setBulkConfirm(undefined)} title="确认批量变更"
      description={`将对当前域名已选择的 ${selected.length} 条记录执行${bulkConfirm==='delete'?'删除':bulkConfirm==='disable'?'暂停':'启用'}，结果会逐条显示在任务中心。`}
      danger={bulkConfirm==='delete'} pending={bulk.isPending} onConfirm={()=>bulkConfirm&&bulk.mutate(bulkConfirm)}/>
  </>;
}

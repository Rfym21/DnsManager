import {useSelectionConfirmation} from '../lib/page-selection';
import {useId,useRef,useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import {toast} from 'sonner';
import {api,formatTime,queryString} from '../lib/api';
import type {DNSRecord,Job,List,ResourceObject} from '../lib/types';
import {BulkBar} from './bulk-bar';
import {Button,Confirm,Drawer,ErrorState,Field,LoadingBoundary,Pagination} from './ui';
import './management.css';

function certificateDomains(item:ResourceObject){
 const {domains,domain}=item.data;
 return Array.isArray(domains)?domains.join('、'):typeof domain==='string'?domain:'';
}

function certificateLabel(item:ResourceObject){
 return [item.name,certificateDomains(item),`ID ${item.id}`].filter(Boolean).join(' · ');
}

export function CertificateIdentity({item}:{item:ResourceObject}){
 return <dl className="definition management-identity">
  <dt>证书名称</dt><dd>{item.name}</dd>
  <dt>证书域名</dt><dd>{certificateDomains(item)||'未提供'}</dd>
  <dt>证书 ID</dt><dd><code>{item.id}</code></dd>
 </dl>;
}

type BatchResponse={items:{id:string;status:number;result:{message?:string;code?:string;job?:Job}}[];failed:number;succeeded:number};
export function BulkActions({kind,ids,onComplete,certificates=[]}:{kind:string;ids:string[];onComplete:()=>void;certificates?:ResourceObject[]}){
 const client=useQueryClient();const[operation,setOperation]=useState('');const[value,setValue]=useState('');const[confirm,setConfirm]=useSelectionConfirmation(ids);const[result,setResult]=useState<BatchResponse>();
 const domain=kind==='domains';const actions=domain?[['remark','修改备注'],['category','修改分类'],['notice_on','开启到期提醒'],['notice_off','关闭到期提醒'],['refresh_expire','刷新到期日期'],['hidden_on','隐藏域名'],['hidden_off','显示域名'],['quicklogin_on','开启单域登录'],['quicklogin_off','关闭单域登录'],['delete','移除域名']]:[['pause','批量暂停'],['resume','批量启用'],['execute','立即执行'],['reset','重置状态'],...(kind==='certificates'?[['auto_on','开启自动续期'],['auto_off','关闭自动续期'],['renew','批量续期']]:[]),...(kind==='deployments'?[['auto_on','开启自动部署'],['auto_off','关闭自动部署'],['change_certificate','更换证书']]:[]),['delete','删除配置']];
 const certificateHelp=useId();
 const certificate=operation==='change_certificate'?certificates.find(item=>item.id===value):undefined;
 const editValue=operation==='remark'||operation==='category';
 const label=actions.find(([v])=>v===operation)?.[1]??'';
 const target=certificate?`目标证书为“${certificateLabel(certificate)}”。`:editValue?(value?`新值为“${value}”。`:'留空将清除原值。'):'';
 const canConfirm=!!label&&ids.length>0&&ids.length<=200&&(operation!=='change_certificate'||!!certificate);
 const confirmation=operation+target;
 const mutation=useMutation({
  mutationFn:()=>{
   let op=operation;
   const data:Record<string,unknown>={};
   if(domain){
    if(editValue)data[op]=value;
    for(const [prefix,key]of [['notice','expiry_notice_enabled'],['hidden','hidden'],['quicklogin','quicklogin_enabled']]){
     if(op.startsWith(prefix+'_')){data[key]=op.endsWith('_on');op=prefix;}
    }
   }else if(op.startsWith('auto_')){
    data[kind==='certificates'?'auto_renew':'auto_deploy']=op.endsWith('_on');
    op='set_auto';
   }else if(op==='change_certificate')data.certificate_id=value;
   return api<BatchResponse>(domain?'/domain-batches':'/objects/'+kind+'/batch',{method:'POST',json:{operation:op,ids,data}});
  },
  onSuccess:r=>{
   setResult(r);setConfirm(undefined);
   client.invalidateQueries({queryKey:[domain?'domains':'objects']});
   onComplete();
  },
 });
 return <>
  {ids.length>0&&<BulkBar>
   <span>已选 {ids.length} 项</span>
   <select aria-label="批量操作" value={operation} onChange={e=>{setOperation(e.target.value);setValue('');}}>
    <option value="">选择批量操作</option>
    {actions.map(([v,l])=><option key={v} value={v}>{l}</option>)}
   </select>
   {editValue&&<input aria-label="批量新值" value={value} onChange={e=>setValue(e.target.value)} placeholder="新值，留空可清除"/>}
   {operation==='change_certificate'&&<div className="bulk-certificate">
    <select aria-label="批量替换证书" aria-describedby={certificate?certificateHelp:undefined} value={certificate?.id??''} onChange={e=>setValue(e.target.value)}>
     <option value="">选择证书</option>
     {certificates.map(item=><option key={item.id} value={item.id}>{certificateLabel(item)}</option>)}
    </select>
    {certificate&&<span id={certificateHelp} className="field-selection">{certificateLabel(certificate)}</span>}
   </div>}
   <Button disabled={!canConfirm||mutation.isPending} onClick={()=>{mutation.reset();setConfirm(confirmation);}}>执行所选操作</Button>
   <Button variant="ghost" onClick={onComplete}>清空选择</Button>
  </BulkBar>}
  <Confirm open={canConfirm&&confirm===confirmation} onClose={()=>!mutation.isPending&&setConfirm(undefined)} title="确认批量操作"
   description={<>将对 {ids.length} 项执行“{label}”。{target&&<span className="record-value">{target}</span>}每项独立执行，失败项会保留原因。</>}
   confirmLabel={operation==='delete'?'确认删除':`确认${label}`} pending={mutation.isPending} error={mutation.error}
   danger={operation==='delete'} onConfirm={()=>mutation.mutate()}/>
  <Drawer open={!!result} onClose={()=>setResult(undefined)} title="批量操作结果" description="查看每一项的执行状态和失败原因。">
   <p>成功 {result?.succeeded} · 失败 {result?.failed}</p>
   {result?.items.map(item=><div className="card" key={item.id}>
    <code>{item.id}</code><p>{item.status<400?'已完成':item.result.message||item.result.code||'操作失败'}</p>
    {item.result.job&&<Link to={'/jobs/'+item.result.job.id}>查看执行任务</Link>}
   </div>)}
  </Drawer>
 </>;
}

export function CertificateMaterial({item,onClose}:{item?:ResourceObject;onClose:()=>void}){
 const client=useQueryClient();const[form,setForm]=useState({fullchain:'',private_key:''});const mutation=useMutation({mutationFn:()=>api('/certificates/'+item?.id+'/material',{method:'PUT',json:{...form,version:item?.version}}),onSuccess:()=>{client.invalidateQueries({queryKey:['objects']});client.invalidateQueries({queryKey:['object-refs']});toast.success('证书材料已更新，自动部署将使用新证书');onClose();}});
 return <Drawer open={!!item} onClose={()=>!mutation.isPending&&onClose()} title="替换证书材料" description="更新原证书的完整证书链与私钥，保留部署任务的关联。"
  footer={<Button variant="primary" pending={mutation.isPending} type="submit" form="certificate-material">验证并替换</Button>}>
  {item&&<CertificateIdentity item={item}/>}
  <form id="certificate-material" onSubmit={e=>{e.preventDefault();mutation.mutate();}}>
   {!!mutation.error&&<ErrorState inline error={mutation.error}/>}
   <Field label="新的完整证书链"><textarea required className="mono" rows={9} value={form.fullchain} onChange={e=>setForm({...form,fullchain:e.target.value})}/></Field>
   <Field label="新的私钥"><textarea required className="mono" autoComplete="off" rows={9} value={form.private_key} onChange={e=>setForm({...form,private_key:e.target.value})}/></Field>
  </form>
 </Drawer>;
}

type RecordPickerProps={domainID:string;value:string;onChange:(r:DNSRecord)=>void};
export function RecordPicker(props:RecordPickerProps){
 return <DomainRecords key={props.domainID} {...props}/>;
}

function recordLabel(record:DNSRecord){
 const values=record.values?.length?record.values.join('\n'):record.value;
 return `${record.type} ${record.name} → ${values} · ${record.line||'默认'} · ${record.id?'ID '+record.id:'无记录 ID'}`;
}

function DomainRecords({domainID,value,onChange}:RecordPickerProps){
 const [search,setSearch]=useState('');
 const [page,setPage]=useState(1);
 const [picked,setPicked]=useState<DNSRecord>();
 const startRef=useRef<HTMLDivElement>(null);
 const selectionID=useId();
 const query=useQuery({queryKey:['record-picker',domainID,search,page],queryFn:({signal})=>api<List<DNSRecord>>('/domains/'+domainID+'/records'+queryString({search,page,page_size:50}),{signal}),enabled:!!domainID});
 const records=query.data?.items??[];
 const current=records.find(record=>record.id===value);
 const selected=current??(picked?.id===value?picked:undefined);
 const preview=selected?recordLabel(selected):'已绑定 ID '+value;
 function changePage(next:number){
  // A record loaded for an existing binding may not be on the next page.
  if(current?.id)setPicked(current);
  setPage(next);
 }
 return <>
  <Field label="搜索解析记录"><input disabled={!domainID} placeholder="按主机或记录值搜索" value={search} onChange={e=>{setSearch(e.target.value);changePage(1);}}/></Field>
  <div ref={startRef} tabIndex={-1}>
   {!!query.error&&<ErrorState inline error={query.error} retry={()=>query.refetch()}/>}
   <Field label="选择绑定记录">
    <select aria-label="选择绑定记录" aria-describedby={value?selectionID:undefined} required disabled={!domainID||query.isFetching} value={value} onChange={e=>{
     const record=records.find(r=>r.id===e.target.value);
     if(record?.id){setPicked(record);onChange(record);}
    }}>
     <option value="">选择域名后选择记录</option>
     {value&&!current&&<option value={value}>{preview}</option>}
     {records.map((record,index)=><option value={record.id??''} disabled={!record.id} key={record.id?'id-'+record.id:'missing-'+index}>{recordLabel(record)}</option>)}
    </select>
    {value&&<span id={selectionID} className="field-selection record-value">{preview}</span>}
   </Field>
   {query.data&&<Pagination page={page} pageSize={50} total={query.data.pagination?.total} onPage={changePage} startRef={startRef}/>}
  </div>
 </>;
}

export function TargetRecordFields({value,onChange}:{value:Partial<DNSRecord>;onChange:(v:Partial<DNSRecord>)=>void}){
 return <fieldset className="field-set"><legend>目标解析</legend><Field label="目标类型"><select value={value.type??'A'} onChange={e=>onChange({...value,type:e.target.value})}>{['A','AAAA','CNAME','TXT','MX','SRV','ALIAS'].map(t=><option key={t}>{t}</option>)}</select></Field><Field label="目标记录值"><textarea required value={value.value??''} onChange={e=>onChange({...value,value:e.target.value,values:undefined})}/></Field><Field label="目标 TTL（秒）"><input type="number" min={1} value={value.ttl??300} onChange={e=>onChange({...value,ttl:Number(e.target.value)})}/></Field><Field label="目标线路"><input value={value.line??''} placeholder="留空保持原线路" onChange={e=>onChange({...value,line:e.target.value})}/></Field>{['MX','SRV'].includes(value.type??'')&&<Field label="目标优先级"><input type="number" min={0} max={65535} value={value.priority??0} onChange={e=>onChange({...value,priority:Number(e.target.value)})}/></Field>}</fieldset>;
}

export function MonitorHistory({item,onClose}:{item:ResourceObject;onClose:()=>void}){
 const client=useQueryClient();
 const [page,setPage]=useState(1);
 const [outcome,setOutcome]=useState('');
 const [clear,setClear]=useState(false);
 const query=useQuery({queryKey:['monitor-history',item.id,page,outcome],queryFn:({signal})=>api<List<{id:string;created_at:string;detail:{switched?:boolean;job_id?:string}}>>('/objects/monitors/'+item.id+'/history'+queryString({page,page_size:25,outcome}),{signal})});
 const mutation=useMutation({
  mutationFn:()=>api('/objects/monitors/'+item.id+'/history',{method:'DELETE',json:{before:new Date().toISOString()}}),
  onSuccess:()=>{
   setClear(false);setPage(1);
   client.invalidateQueries({queryKey:['monitor-history',item.id]});
  },
 });
 return <Drawer open onClose={onClose} title="切换历史" description="查看故障切换和恢复主状态的记录。">
  <dl className="definition management-identity">
   <dt>监控策略</dt><dd>{item.name}</dd>
   <dt>策略 ID</dt><dd><code>{item.id}</code></dd>
  </dl>
  <div className="toolbar">
   <select aria-label="切换动作筛选" value={outcome} onChange={e=>{setOutcome(e.target.value);setPage(1);}}>
    <option value="">全部动作</option><option value="failure">故障切换</option><option value="recovery">恢复主状态</option>
   </select>
   <Button onClick={()=>{mutation.reset();setClear(true);}}>清理历史</Button>
  </div>
  <LoadingBoundary pending={query.isPending} error={query.error} hasData={!!query.data} retry={()=>query.refetch()}>
   {query.data?.items.map(event=><div className="card" key={event.id}>
    <p>{formatTime(event.created_at)} · {event.detail.switched?'切换到备用状态':'恢复主状态'}</p>
    {event.detail.job_id&&<Link to={'/jobs/'+event.detail.job_id}>查看任务日志</Link>}
   </div>)}
   <Pagination page={page} pageSize={25} total={query.data?.pagination?.total} onPage={setPage} resetDrawer/>
  </LoadingBoundary>
  <Confirm open={clear} onClose={()=>!mutation.isPending&&setClear(false)} title="清理切换历史" confirmLabel="确认清理" danger
   description={`将清空策略“${item.name}”（ID ${item.id}）的全部切换历史，不受当前筛选条件限制。审计记录仍按实例保留策略保存。`}
   pending={mutation.isPending} error={mutation.error} onConfirm={()=>mutation.mutate()}/>
 </Drawer>;
}

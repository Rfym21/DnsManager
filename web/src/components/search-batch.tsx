import {useBatchRisk} from './batch-risk';
import {useRef,useState} from 'react';
import {Link} from 'react-router-dom';
import {api} from '../lib/api';
import {recordTypes,applyRecordCapabilities,type RecordCapabilities} from '../lib/batch-capabilities';
import {validateRecord} from '../lib/records';
import type {DNSRecord,Domain,Job} from '../lib/types';
import {Button,Drawer,ErrorState,Field} from './ui';
export function SearchBatch({domain,records,canWrite}:{domain:Domain;records:DNSRecord[];canWrite:boolean}){
  const {confirmRisk, riskDialog} = useBatchRisk();

 const[selected,setSelected]=useState<string[]>([]);const[open,setOpen]=useState(false);const[drafts,setDrafts]=useState<DNSRecord[]>([]);const[operation,setOperation]=useState('update');const[error,setError]=useState<unknown>();const[pending,setPending]=useState(false);const[job,setJob]=useState<Job>();const[caps,setCaps]=useState<RecordCapabilities>();const key=useRef('');
 async function edit(){setError(undefined);setOperation('update');setPending(true);setOpen(true);setCaps(undefined);setDrafts(records.filter(r=>r.id&&selected.includes(r.id)).map(r=>({...r})));key.current=crypto.randomUUID();try{const capabilities=await api<RecordCapabilities>(`/domains/${domain.id}/capabilities`);setCaps(capabilities);if(capabilities.capabilities.zone_ttl===true)setDrafts(current=>current.map(record=>({...record,ttl:1})));}catch(error){setError(error);}finally{setPending(false);}}
 async function submit(){setError(undefined);setPending(true);try{if(!caps)throw new Error('平台能力尚未加载，请关闭后重新打开');if(operation==='disable'&&(caps.capabilities.status===false||caps.capabilities.disable===false))throw new Error('平台不支持暂停记录');if(!drafts.length||drafts.length>10000)throw new Error('请选择 1–10000 条记录');const prepared=operation==='update'?drafts.map(record=>{const error=validateRecord(record);if(error)throw new Error(error);return applyRecordCapabilities(record,caps,record.line??'');}):drafts;const result=await confirmRisk(risk_confirmation=>api<{job:Job}>('/record-batches',{method:'POST',headers:{'Idempotency-Key':key.current},json:{risk_confirmation,domain_ids:[domain.id],records:prepared,operation}}));setJob(result.job);setOpen(false);setSelected([]);}catch(error){setError(error);}finally{setPending(false);}}
 return <>{riskDialog}<div className="toolbar"><h3 className="mono">{domain.name}</h3>{canWrite&&<Button disabled={!selected.length} onClick={edit}>编辑已选 {selected.length} 条</Button>}</div>{job&&<p role="status">批次已提交 · <Link to={`/jobs/${job.id}`}>查看真实任务结果</Link></p>}<div className="table-scroll"><table className="responsive-table">
        <thead><tr>{canWrite&&<th className="row-select"><label><input type="checkbox" aria-label={`选择 ${domain.name} 全部搜索结果`} checked={!!records.length&&records.every(r=>r.id&&selected.includes(r.id))} onChange={e=>setSelected(e.target.checked?records.flatMap(r=>r.id?[r.id]:[]):[])}/><span className="mobile-label">全选当前域名的结果</span></label></th>}<th>类型</th><th>主机</th><th>值</th><th>TTL</th></tr></thead>
        <tbody>{records.map((r,i)=><tr key={r.id??i}>{canWrite&&<td className="row-select"><label><input type="checkbox" disabled={!r.id} aria-label={`选择搜索记录 ${domain.name} ${r.type} ${r.name}`} checked={!!r.id&&selected.includes(r.id)} onChange={e=>r.id&&setSelected(e.target.checked?[...selected,r.id]:selected.filter(id=>id!==r.id))}/></label></td>}
          <td className="row-title">{r.type}</td>
          <td className="mono" data-label="主机">{r.name}</td>
          <td className="mono" data-label="值">{r.value}</td>
          <td data-label="TTL">{r.ttl}</td>
        </tr>)}</tbody>
      </table></div><Drawer open={open} onClose={()=>!pending&&setOpen(false)} title={`批量编辑 · ${domain.name}`} description="平台记录 ID 保持在原域名中；确认每条变化后提交持久化任务。" footer={<><Button disabled={pending} onClick={()=>setOpen(false)}>取消</Button><Button variant={operation==='delete'?'danger':'primary'} pending={pending} disabled={!caps} onClick={submit}>确认 {drafts.length} 条变更</Button></>}>{!!error&&<ErrorState inline error={error}/>}<Field label="搜索结果批量操作"><select disabled={pending} value={operation} onChange={e=>{setOperation(e.target.value);key.current=crypto.randomUUID();}}>{[['update','修改记录'],['remark','修改备注'],['enable','启用记录'],['disable','暂停记录'],['delete','删除记录']].filter(([v])=>!(v==='remark'&&caps?.capabilities.remark===0)&&!(['enable','disable'].includes(v)&&caps?.capabilities.status===false)&&!(v==='disable'&&caps?.capabilities.disable===false)).map(([v,l])=><option value={v} key={v}>{l}</option>)}</select></Field>{drafts.map((record,index)=><section className="card" key={record.id}><h3>{record.type} · {record.name}</h3>{operation==='update'&&<>
 <Field label={`第 ${index+1} 条类型`}><select disabled={!caps} value={record.type} onChange={event=>{
    const type=event.target.value;
    setDrafts(current=>current.map((row,i)=>i===index?{
      ...row,type,values:undefined,priority:type==='MX'?row.priority??10:undefined,
      proxied:row.proxied&&['A','AAAA','CNAME'].includes(type),
    }:row));
    key.current=crypto.randomUUID();
 }}>{recordTypes(caps?.capabilities??{}).map(type=><option key={type}>{type}</option>)}</select></Field>
 <Field label={`第 ${index+1} 条记录值`}><textarea value={record.value} onChange={e=>{setDrafts(before=>before.map((r,i)=>i===index?{...r,value:e.target.value,values:undefined}:r));key.current=crypto.randomUUID();}}/></Field>{caps?.capabilities.zone_ttl===true?<p className="sub">保留域名当前的 TTL</p>:<Field label={`第 ${index+1} 条 TTL`}><input type="number" min={1} value={record.ttl} onChange={e=>{setDrafts(before=>before.map((r,i)=>i===index?{...r,ttl:Number(e.target.value)}:r));key.current=crypto.randomUUID();}}/></Field>}<Field label={`第 ${index+1} 条线路`}><select value={record.line} onChange={e=>{setDrafts(before=>before.map((r,i)=>i===index?{...r,line:e.target.value}:r));key.current=crypto.randomUUID();}}>{caps?.lines.map(l=><option value={l.id} key={l.id}>{l.name}</option>)}</select></Field></>}{caps?.capabilities.remark!==0&&['update','remark'].includes(operation)&&<Field label={`第 ${index+1} 条备注`}><input value={record.remark??''} onChange={e=>{setDrafts(before=>before.map((r,i)=>i===index?{...r,remark:e.target.value}:r));key.current=crypto.randomUUID();}}/></Field>}<p className="mono">原值：{records.find(r=>r.id===record.id)?.value}</p></section>)}</Drawer></>;
}

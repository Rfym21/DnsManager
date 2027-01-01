import {useRef,useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {toast} from 'sonner';
import {api,queryString} from '../lib/api';
import type {DNSRecord,List} from '../lib/types';
import {Button,ErrorState,Field,LoadingBoundary,Pagination} from './ui';
export function WeightRecords({domainID,canWrite}:{domainID:string;canWrite:boolean}){
 const[form,setForm]=useState({name:'www',type:'A',line:'default'});const[filter,setFilter]=useState<typeof form>();const[page,setPage]=useState(1);
 const startRef=useRef<HTMLDivElement>(null);
 const query=useQuery({queryKey:['weight-records',domainID,filter,page],queryFn:({signal})=>api<List<DNSRecord>>('/domains/'+domainID+'/records'+queryString({...filter,page,page_size:50}),{signal}),enabled:!!filter});
 return <>
  <h3>逐记录权重</h3>
  <div className="toolbar">{[['name','权重主机'],['line','权重线路']].map(([key,label])=><Field key={key} label={label}><input value={form[key as 'name'|'line']} onChange={e=>setForm({...form,[key]:e.target.value})}/></Field>)}<Field label="权重记录类型"><select value={form.type} onChange={e=>setForm({...form,type:e.target.value})}>{['A','AAAA','CNAME'].map(t=><option key={t}>{t}</option>)}</select></Field><Button disabled={!form.name||!form.line} onClick={()=>{setFilter({...form});setPage(1);}}>加载记录权重</Button></div>
  {filter&&<div ref={startRef} tabIndex={-1} role="region" aria-label="逐记录权重列表">
   <LoadingBoundary pending={query.isPending} error={query.error} hasData={!!query.data}>
    {query.data&&!query.data.items.length?<p role="status">没有匹配的权重记录。</p>:
     <div className="table-scroll"><table className="responsive-table"><thead><tr><th>记录</th><th>值</th><th>权重（0–100）</th></tr></thead><tbody>{query.data?.items.map(r=><WeightRow key={r.id+':'+r.weight} domainID={domainID} record={r} canWrite={canWrite}/>)}</tbody></table></div>}
    <Pagination page={page} total={query.data?.pagination?.total} onPage={setPage} startRef={startRef}/>
   </LoadingBoundary>
  </div>}
 </>;
}
function WeightRow({domainID,record,canWrite}:{domainID:string;record:DNSRecord;canWrite:boolean}){
 const client=useQueryClient();const[value,setValue]=useState(record.weight??0);const mutation=useMutation({mutationFn:()=>api('/domains/'+domainID+'/weights',{method:'PUT',json:{record_id:record.id,weight:value}}),onSuccess:()=>{toast.success('权重已保存');client.invalidateQueries({queryKey:['records',domainID]});}});
 return <tr><td className="row-title">{record.name}<small className="cell-secondary">{record.id}</small></td><td className="mono record-value" data-label="记录值">{record.value}</td><td data-label="权重 0–100"><form className="actions" onSubmit={e=>{e.preventDefault();mutation.mutate();}}><input aria-label={'权重 '+record.id} type="number" min={0} max={100} required disabled={!canWrite} value={value} onChange={e=>setValue(Number(e.target.value))}/>{canWrite&&<Button type="submit" pending={mutation.isPending}>保存权重</Button>}{mutation.error&&<ErrorState inline error={mutation.error}/>}</form></td></tr>;
}

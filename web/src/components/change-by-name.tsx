import {useState} from 'react';
import {useMutation} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import {api} from '../lib/api';
import {domainLabels} from '../lib/domain-labels';
import type {DNSRecord,Domain,Job,List} from '../lib/types';
import {useBatchRisk} from './batch-risk';
import {Button,Confirm,ErrorState,Field} from './ui';

type Plan={domain_id:string;domain_name:string;records:DNSRecord[];error?:string};
type Result={id:string;name:string;job?:Job;error?:string};

export function ChangeByName({domains,labels=domainLabels(domains)}:{domains:Domain[];labels?:ReadonlyMap<string,string>}){
  const [open,setOpen]=useState(false);
  const [selection,setSelection]=useState(()=>new Set<string>());
  const [form,setForm]=useState({name:'www',type:'A',value:'',ttl:0});
  const [plans,setPlans]=useState<Plan[]>();
  const [confirm,setConfirm]=useState(false);
  const [results,setResults]=useState<Result[]>();
  const {confirmRisk,riskDialog}=useBatchRisk(labels);
  const ids=domains.filter(d=>selection.has(d.id)).map(d=>d.id);
  const preview=useMutation({
    mutationFn:()=>api<List<Plan>>('/record-changes/preview',{method:'POST',json:{...form,domain_ids:ids}}),
    onSuccess:r=>{setPlans(r.items);setResults(undefined);},
  });
  const submit=useMutation({
    mutationFn:async()=>{
      const results:Result[]=[];
      for(const plan of plans??[]){
        if(!plan.records.length)continue;
        const target={id:plan.domain_id,name:labels.get(plan.domain_id)??plan.domain_name};
        try{
          const r=await confirmRisk(risk_confirmation=>api<{job:Job}>('/record-batches',{
            method:'POST',json:{risk_confirmation,domain_ids:[plan.domain_id],operation:'update',records:plan.records},
          }));
          results.push({...target,job:r.job});
        }catch(error){
          results.push({...target,error:error instanceof Error?error.message:String(error)});
        }
      }
      return results;
    },
    onSuccess:r=>{setResults(r);setConfirm(false);setPlans(undefined);},
  });
  const pending=preview.isPending||submit.isPending;

  function selectDomain(id:string,checked:boolean){
    const next=new Set(ids);
    if(checked)next.add(id);
    else next.delete(id);
    setSelection(next);
    setPlans(undefined);
  }

  return <section className="card">
    {riskDialog}
    <Button aria-expanded={open} onClick={()=>setOpen(!open)}>按主机名跨域名改值</Button>
    {open&&<>
      <p>优先匹配同类型记录；A、AAAA、CNAME 无同类型时回退到这三种类型。匹配记录中优先默认线路，保留 TTL、状态和备注。</p>
      <fieldset className="field-set" disabled={pending} style={{marginTop:16}}>
        <legend className="field-label">快捷改值域名（已选 {ids.length} 个）</legend>
        <div style={{maxHeight:'min(20rem, 55dvh)',overflowY:'auto',paddingInline:6}}>
          {domains.map(d=><label key={d.id} className="check-field" style={{marginBottom:0,minHeight:44,paddingBlock:6}}>
            <input type="checkbox" checked={selection.has(d.id)} onChange={e=>selectDomain(d.id,e.target.checked)}/>
            <span className="mono">{labels.get(d.id)??d.name}</span>
          </label>)}
        </div>
      </fieldset>
      {([['name','主机名'],['value','新记录值']] as const).map(([key,label])=><Field key={key} label={label}>
        <input disabled={pending} required value={form[key]} onChange={e=>{setForm({...form,[key]:e.target.value});setPlans(undefined);}}/>
      </Field>)}
      <Field label="新的记录类型">
        <select disabled={pending} value={form.type} onChange={e=>{setForm({...form,type:e.target.value});setPlans(undefined);}}>
          {['A','AAAA','CNAME','TXT','MX','SRV','ALIAS'].map(t=><option key={t}>{t}</option>)}
        </select>
      </Field>
      <Field label="新 TTL（0 保留原值）">
        <input disabled={pending} type="number" min={0} value={form.ttl} onChange={e=>{setForm({...form,ttl:Number(e.target.value)});setPlans(undefined);}}/>
      </Field>
      {preview.error&&<ErrorState inline error={preview.error}/>}
      <Button disabled={!ids.length||!form.name||!form.value||submit.isPending} pending={preview.isPending} onClick={()=>preview.mutate()}>预览匹配记录</Button>
      {plans?.map(plan=><div className="change-preview" key={plan.domain_id}>
        <h3>{labels.get(plan.domain_id)??plan.domain_name}</h3>
        {plan.error?<p role="alert">{plan.error}</p>:plan.records.map(r=><p className="mono" key={r.id}>
          {r.id} · {r.type} {r.name} → <span className="record-value">{r.value}</span> · {r.line} · TTL {r.ttl}
        </p>)}
      </div>)}
      {plans?.some(p=>p.records.length>0)&&<Button variant="primary" onClick={()=>setConfirm(true)}>确认并提交任务</Button>}
      {results?.map(r=><p key={r.id}>{r.name} · {r.job?<Link to={'/jobs/'+r.job.id}>查看执行任务</Link>:r.error}</p>)}
      <Confirm open={confirm} onClose={()=>setConfirm(false)} title="提交跨域名改值"
        description={'将创建 '+plans?.filter(p=>p.records.length).length+' 个任务，分别执行预览中的变更。'}
        pending={submit.isPending} error={submit.error} onConfirm={()=>submit.mutate()}/>
    </>}
  </section>;
}

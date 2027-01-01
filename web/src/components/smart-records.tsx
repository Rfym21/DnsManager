import {useBatchRisk} from './batch-risk';
import { useRef, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api } from '../lib/api';
import {supportsAlias,applyRecordCapabilities,type RecordCapabilities} from '../lib/batch-capabilities';
import { domainLabels } from '../lib/domain-labels';
import { parseSmartRecords, type SmartRecord } from '../lib/smart-records';
import type { Domain, Job } from '../lib/types';
import { Button, ErrorState, Field, Pagination } from './ui';

const pageSize = 50;

export function SmartRecords({ domains, labels = domainLabels(domains), initialDomain = '' }: {
  domains: Domain[];
  labels?: ReadonlyMap<string, string>;
  initialDomain?: string;
}) {
  const {confirmRisk, riskDialog} = useBatchRisk(labels);
  const previewStart = useRef<HTMLDivElement>(null);
  const [page, setPage] = useState(1);

  const [text, setText] = useState(''), [domainId, setDomainId] = useState(initialDomain), [value, setValue] = useState(''), [type, setType] = useState(''), [ttl, setTTL] = useState(300), [line, setLine] = useState('');
  const [preview, setPreview] = useState<SmartRecord[]>([]), [error, setError] = useState<unknown>();
  const visibleRows = preview.slice((page - 1) * pageSize, page * pageSize);
  const keys=useRef(new Map<string,string>());const [jobs, setJobs] = useState<{ name: string; id: string }[]>([]);
  const submit = useMutation({ mutationFn: async () => {
    const grouped = new Map<string, SmartRecord[]>();
    for (const row of preview) {
      const group = grouped.get(row.domain.id);
      if (group) group.push(row);
      else grouped.set(row.domain.id, [row]);
    }
    const prepared=await Promise.all([...grouped].filter(([id])=>!jobs.some(j=>j.name===id)).map(async([id,rows])=>{const caps=await api<RecordCapabilities>(`/domains/${id}/capabilities`);return{id,rows,records:rows.map(row=>applyRecordCapabilities(row.record,caps,line))};}));
    for(const group of prepared){let key=keys.current.get(group.id);if(!key){key=crypto.randomUUID();keys.current.set(group.id,key);}const result=await confirmRisk(risk_confirmation=>api<{job:Job}>('/record-batches',{method:'POST',json:{risk_confirmation,domain_ids:[group.id],records:group.records,operation:'create'},headers:{'Idempotency-Key':key}}));setJobs(current=>[...current.filter(j=>j.id!==result.job.id),{name:group.id,id:result.job.id}]);}

  }, onError: setError });
  const editable=!submit.isPending&&!jobs.length;
  const reset = () => { keys.current.clear(); setPreview([]); setPage(1); setJobs([]); setError(undefined); };
  function previewRecords() {
    try {
      setPreview(parseSmartRecords(text, domains, { domainId, value, type, ttl }));
      setPage(1);
      setError(undefined);
      setJobs([]);
    } catch (e) {
      setPreview([]);
      setError(e);
    }
  }
  return <section className="card">{riskDialog}<h2>智能批量添加</h2><p>支持“主机 值 域名”“值 完整主机名”“主机 值”，或使用默认值的完整主机名；多域名分别提交任务。</p>
    <Field label="智能解析内容"><textarea rows={6} value={text} disabled={!editable} onChange={e => { setText(e.target.value); reset(); }} placeholder={'www 192.0.2.10 example.com\n2001:db8::1 api.example.com'} /></Field>
    <div className="field-row"><Field label="智能解析默认域名" showSelection><select disabled={!editable} value={domainId} onChange={e => { setDomainId(e.target.value); if(type==='ALIAS')setType(''); reset(); }}><option value="">每行指定域名</option>{domains.map(d => <option key={d.id} value={d.id}>{labels.get(d.id) ?? d.name}</option>)}</select></Field><Field label="智能解析默认值"><input disabled={!editable} value={value} onChange={e => { setValue(e.target.value); reset(); }} /></Field></div>
    <div className="field-row"><Field label="智能解析类型"><select disabled={!editable} value={type} onChange={e => { setType(e.target.value); reset(); }}><option value="">自动判断 A / AAAA / CNAME</option>{['A', 'AAAA', 'CNAME', 'NS', 'MX', 'TXT', 'CAA', 'ALIAS'].filter(t=>t!=='ALIAS'||domains.some(d=>(!domainId||domainId===d.id)&&supportsAlias(d.provider))).map(t => <option key={t}>{t}</option>)}</select></Field><Field label="智能解析 TTL"><input disabled={!editable} type="number" min={1} value={ttl} onChange={e => { setTTL(Number(e.target.value)); reset(); }} /></Field></div>
    <Field label="智能解析线路" help="填平台线路 ID 或线路名称；留空匹配各平台默认线路。"><input disabled={!editable} value={line} onChange={e => { setLine(e.target.value); reset(); }} /></Field>
    <Button disabled={!editable} onClick={previewRecords}>预览智能解析</Button>
    {!!preview.length && <>
      <div className="table-scroll" ref={previewStart} tabIndex={-1} role="region" aria-label={`智能解析预览，第 ${page} 页`}>
        <table className="responsive-table">
          <thead><tr><th>域名</th><th>类型</th><th>主机</th><th>值</th></tr></thead>
          <tbody>{visibleRows.map(r => <tr key={r.row}>
            <td className="row-title">{labels.get(r.domain.id) ?? r.domain.name}</td>
            <td data-label="类型">{r.record.type}</td>
            <td data-label="主机">{r.record.name}</td>
            <td data-label="值" className="record-value">{r.record.value}</td>
          </tr>)}</tbody>
        </table>
      </div>
      {preview.length > pageSize && <Pagination page={page} pageSize={pageSize} total={preview.length} onPage={setPage} startRef={previewStart}/>}
    </>}
    {!!error && <ErrorState inline error={error} />}
    {!!preview.length && <Button variant="primary" pending={submit.isPending} disabled={jobs.length === new Set(preview.map(r => r.domain.id)).size} onClick={() => { setError(undefined); submit.mutate(); }}>确认提交 {preview.length} 条记录</Button>}
    {!!jobs.length && <><Button disabled={submit.isPending} onClick={()=>{reset();setText('');}}>开始新的智能批次</Button><p>已提交：{jobs.map(j => <Link key={j.id} to={`/jobs/${j.id}`} style={{ marginInline: 8 }}>{labels.get(j.name) ?? j.name}的任务</Link>)}</p></>}
  </section>;
}

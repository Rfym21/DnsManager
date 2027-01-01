import {useId, useMemo, useRef, useState} from 'react';
import {Link} from 'react-router-dom';
import {api, errorMessage} from '../lib/api';
import {recordTypes, applyRecordCapabilities, type RecordCapabilities} from '../lib/batch-capabilities';
import {validateRecord} from '../lib/records';
import type {DNSRecord, Domain, Job} from '../lib/types';
import {useBatchRisk} from './batch-risk';
import {SelectAll} from './bulk-bar';
import {Button, Drawer, ErrorState, Field, Pagination} from './ui';
import './search-batch.css';

const resultPageSize = 50;
const draftPageSize = 10;

interface SearchBatchProps {
  domain: Domain;
  displayName?: string;
  records: DNSRecord[];
  canWrite: boolean;
}

export function SearchBatch({domain, displayName, records, canWrite}: SearchBatchProps) {
  const {confirmRisk, riskDialog} = useBatchRisk(displayName ? new Map([[domain.id, displayName]]) : undefined);
  const name = displayName ?? domain.name;
  const headingId = useId();
  const startRef = useRef<HTMLHeadingElement>(null);
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<Set<string>>(() => new Set());
  const [open, setOpen] = useState(false);
  const [drafts, setDrafts] = useState<DNSRecord[]>([]);
  const [draftPage, setDraftPage] = useState(1);
  const [operation, setOperation] = useState('update');
  const [error, setError] = useState<unknown>();
  const [pending, setPending] = useState(false);
  const [job, setJob] = useState<Job>();
  const [caps, setCaps] = useState<RecordCapabilities>();
  const key = useRef('');

  const originals = useMemo(() => {
    const index = new Map<string, DNSRecord>();
    for (const record of records) if (record.id) index.set(record.id, record);
    return index;
  }, [records]);
  const pageOffset = (page - 1) * resultPageSize;
  const draftOffset = (draftPage - 1) * draftPageSize;
  const allSelected = originals.size > 0 && selected.size === originals.size;

  function selectRecord(id: string, checked: boolean) {
    setSelected(current => {
      const next = new Set(current);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  async function edit() {
    setError(undefined);
    setOperation('update');
    setPending(true);
    setOpen(true);
    setCaps(undefined);
    setDraftPage(1);
    setDrafts(records.filter(r => r.id && selected.has(r.id)).map(r => ({...r})));
    key.current = crypto.randomUUID();
    try {
      const capabilities = await api<RecordCapabilities>(`/domains/${domain.id}/capabilities`);
      setCaps(capabilities);
      if (capabilities.capabilities.zone_ttl === true) {
        setDrafts(current => current.map(record => ({...record, ttl:1})));
      }
    } catch (error) {
      setError(error);
    } finally {
      setPending(false);
    }
  }

  function updateDraft(index: number, patch: Partial<DNSRecord>) {
    setDrafts(current => current.map((record, i) => i === index ? {...record, ...patch} : record));
    key.current = crypto.randomUUID();
  }

  async function submit() {
    setError(undefined);
    setPending(true);
    try {
      if (!caps) throw new Error('平台能力尚未加载，请关闭后重新打开');
      if (operation === 'disable' && (caps.capabilities.status === false || caps.capabilities.disable === false)) {
        throw new Error('平台不支持暂停记录');
      }
      if (!drafts.length || drafts.length > 10000) throw new Error('请选择 1–10000 条记录');
      const prepared = operation === 'update' ? drafts.map((record, index) => {
        try {
          const message = validateRecord(record);
          if (message) throw new Error(message);
          return applyRecordCapabilities(record, caps, record.line ?? '');
        } catch (error) {
          setDraftPage(Math.floor(index / draftPageSize) + 1);
          throw new Error(`第 ${index + 1} 条记录：${errorMessage(error)}`, {cause:error});
        }
      }) : drafts;
      const result = await confirmRisk(risk_confirmation => api<{job:Job}>('/record-batches', {
        method:'POST',
        headers:{'Idempotency-Key':key.current},
        json:{risk_confirmation, domain_ids:[domain.id], records:prepared, operation},
      }));
      setJob(result.job);
      setOpen(false);
      setSelected(new Set());
    } catch (error) {
      setError(error);
    } finally {
      setPending(false);
    }
  }

  return <section className="search-batch" aria-labelledby={headingId}>
    {riskDialog}
    <h3 className="mono" ref={startRef} id={headingId} tabIndex={-1}>{name}</h3>
    {job && <p role="status">批次已提交 · <Link to={`/jobs/${job.id}`}>查看真实任务结果</Link></p>}
    {canWrite && <div className="search-batch-actions">
      <Button disabled={!selected.size} aria-describedby={headingId} onClick={edit}>编辑已选 {selected.size} 条</Button>
      {selected.size > 0 && <Button variant="ghost" onClick={() => setSelected(new Set())}>取消选择</Button>}
    </div>}
    <div className="table-scroll">
      <table className="responsive-table" aria-labelledby={headingId}>
        <thead><tr>
          {canWrite && <th className="row-select"><label>
            <SelectAll aria-label={`选择 ${name} 全部搜索结果`} disabled={!originals.size}
              checked={allSelected} partial={selected.size > 0 && !allSelected}
              onChange={e => setSelected(e.target.checked ? new Set(originals.keys()) : new Set())}/>
            {records.length > resultPageSize
              ? <span>全选所有页（{originals.size} 条）</span>
              : <span className="mobile-label">全选当前域名的结果</span>}
          </label></th>}
          <th>类型</th><th>主机</th><th>值</th><th>TTL</th>
        </tr></thead>
        <tbody>{records.slice(pageOffset, pageOffset + resultPageSize).map((r, i) => <tr key={r.id ? 'id:' + r.id : 'row:' + (pageOffset + i)}>
          {canWrite && <td className="row-select"><label>
            <input type="checkbox" disabled={!r.id} aria-label={`选择搜索记录 ${name} ${r.type} ${r.name}`}
              checked={!!r.id && selected.has(r.id)} onChange={e => r.id && selectRecord(r.id, e.target.checked)}/>
          </label></td>}
          <td className="row-title">{r.type}</td>
          <td className="mono" data-label="主机">{r.name}</td>
          <td className="mono record-value" data-label="值">{r.value}</td>
          <td data-label="TTL">{r.ttl}</td>
        </tr>)}</tbody>
      </table>
    </div>
    {records.length > resultPageSize && <Pagination page={page} pageSize={resultPageSize}
      total={records.length} startRef={startRef} onPage={setPage}/>}
    <Drawer open={open} onClose={() => !pending && setOpen(false)} title="批量编辑"
      description="平台记录 ID 保持在原域名中；确认每条变化后提交持久化任务。"
      footer={<>
        <Button disabled={pending} onClick={() => setOpen(false)}>取消</Button>
        <Button variant={operation === 'delete' ? 'danger' : 'primary'} pending={pending}
          disabled={!caps} onClick={submit}>确认 {drafts.length} 条变更</Button>
      </>}>
      <p className="field-selection">{name}</p>
      {!!error && <ErrorState inline error={error}/>}
      <Field label="搜索结果批量操作">
        <select disabled={pending} value={operation} onChange={e => {
          setOperation(e.target.value);
          key.current = crypto.randomUUID();
        }}>
          <option value="update">修改记录</option>
          {caps?.capabilities.remark !== 0 && <option value="remark">修改备注</option>}
          {caps?.capabilities.status !== false && <option value="enable">启用记录</option>}
          {caps?.capabilities.status !== false && caps?.capabilities.disable !== false && <option value="disable">暂停记录</option>}
          <option value="delete">删除记录</option>
        </select>
      </Field>
      {drafts.slice(draftOffset, draftOffset + draftPageSize).map((record, i) => {
        const index = draftOffset + i;
        return <section className="card" key={record.id}>
          <h3>{record.type} · {record.name}</h3>
          {operation === 'update' && <>
            <Field label={`第 ${index + 1} 条类型`}>
              <select disabled={!caps} value={record.type} onChange={event => {
                const type = event.target.value;
                updateDraft(index, {
                  type, values:undefined, priority:type === 'MX' ? record.priority ?? 10 : undefined,
                  proxied:record.proxied && ['A','AAAA','CNAME'].includes(type),
                });
              }}>
                {recordTypes(caps?.capabilities ?? {}).map(type => <option key={type}>{type}</option>)}
              </select>
            </Field>
            <Field label={`第 ${index + 1} 条记录值`}>
              <textarea value={record.value} onChange={e => updateDraft(index, {value:e.target.value, values:undefined})}/>
            </Field>
            {caps?.capabilities.zone_ttl === true ? <p className="sub">保留域名当前的 TTL</p> :
              <Field label={`第 ${index + 1} 条 TTL`}>
                <input type="number" min={1} value={record.ttl} onChange={e => updateDraft(index, {ttl:Number(e.target.value)})}/>
              </Field>}
            <Field label={`第 ${index + 1} 条线路`} showSelection>
              <select value={record.line} onChange={e => updateDraft(index, {line:e.target.value})}>
                {caps?.lines.map(line => <option value={line.id} key={line.id}>{line.name}</option>)}
              </select>
            </Field>
          </>}
          {caps?.capabilities.remark !== 0 && ['update','remark'].includes(operation) &&
            <Field label={`第 ${index + 1} 条备注`}>
              <input value={record.remark ?? ''} onChange={e => updateDraft(index, {remark:e.target.value})}/>
            </Field>}
          <p className="mono record-value">原值：{record.id && originals.get(record.id)?.value}</p>
        </section>;
      })}
      {drafts.length > draftPageSize && <Pagination resetDrawer page={draftPage} pageSize={draftPageSize}
        total={drafts.length} onPage={setDraftPage}/>}
    </Drawer>
  </section>;
}

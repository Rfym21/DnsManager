import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '../lib/api';
import { Button, ErrorState, Field } from './ui';

type Dates = { registered_at?: string | null; expires_at?: string | null; expiry_notice_enabled: boolean };
type ManualDates = { registered_at: string; expires_at: string };

// Both the manual date endpoint and the asset ledger use UTC calendar dates.
function utcDate(value?: string | null) {
  if (!value) return '';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '' : date.toISOString().slice(0, 10);
}

export function DomainDate({ value, fallback = '未查询' }: { value?: string | null; fallback?: string }) {
  const date = utcDate(value);
  return date ? <time dateTime={date}>{date}</time> : <>{fallback}</>;
}

export function DomainDates({ id, canWrite }: { id: string; canWrite: boolean }) {
  const client = useQueryClient();
  const [error, setError] = useState<unknown>();
  const [manual, setManual] = useState<ManualDates>();
  const queryKey = ['domain-dates', id];
  const path = `/domains/${id}/dates`;
  const query = useQuery({ queryKey, queryFn: ({ signal }) => api<Dates>(path, { signal }) });

  function saved() {
    setError(undefined);
    return Promise.all([
      client.invalidateQueries({ queryKey }),
      client.invalidateQueries({ queryKey: ['domains'] }),
      client.invalidateQueries({ queryKey: ['domain', id] }),
    ]);
  }

  const refresh = useMutation({
    mutationFn: () => api(`${path}/refresh`, { method: 'POST', json: {} }),
    onSuccess: saved, onError: setError,
  });
  const save = useMutation({
    mutationFn: (enabled: boolean) => api(path, { method: 'PUT', json: { expiry_notice_enabled: enabled } }),
    onSuccess: saved, onError: setError,
  });
  const edit = useMutation({
    mutationFn: (dates: ManualDates) => api(path, { method: 'PUT', json: dates }),
    onSuccess: () => { setManual(undefined); return saved(); }, onError: setError,
  });

  return <section className="card" aria-label="域名注册与到期信息">
    <div className="card-header">
      <h2>注册与到期</h2>
      {canWrite && <Button pending={refresh.isPending} onClick={() => refresh.mutate()}>查询注册局</Button>}
    </div>
    <p>
      <span className="mr-4 inline-block">注册日期 <DomainDate value={query.data?.registered_at} fallback="尚未查询"/></span>{' '}
      <span className="inline-block">到期日期 <DomainDate value={query.data?.expires_at} fallback="尚未查询"/></span>
    </p>
    {canWrite && <>
      <div className="field">
        <span className="field-label">到期提醒</span>
        <span className="field-help">提醒天数在实例设置中配置；查询未返回的日期会保留。手动日期作为备用值，自动刷新可用注册局返回的日期更新。</span>
        <label className="check-field">
          <input type="checkbox" checked={query.data?.expiry_notice_enabled ?? false} disabled={!query.data || save.isPending} onChange={e => save.mutate(e.target.checked)}/>
          启用此域名的到期提醒
        </label>
      </div>
      <Button variant="ghost" disabled={!query.data || edit.isPending} onClick={() => setManual({
        registered_at: utcDate(query.data?.registered_at),
        expires_at: utcDate(query.data?.expires_at),
      })}>手动维护日期</Button>
      {manual && <form onSubmit={e => { e.preventDefault(); edit.mutate(manual); }}>
        <div className="field-row">
          <Field label="注册日期">
            <input type="date" value={manual.registered_at} onChange={e => setManual({ ...manual, registered_at: e.target.value })}/>
          </Field>
          <Field label="到期日期">
            <input type="date" value={manual.expires_at} min={manual.registered_at} onChange={e => setManual({ ...manual, expires_at: e.target.value })}/>
          </Field>
        </div>
        <div className="form-actions">
          <Button type="submit" pending={edit.isPending}>保存日期</Button>
          <Button variant="ghost" disabled={edit.isPending} onClick={() => setManual(undefined)}>取消</Button>
        </div>
      </form>}
    </>}
    {!!(error || query.error) && <ErrorState inline error={error || query.error}/>}
  </section>;
}

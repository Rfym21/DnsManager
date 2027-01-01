import {useBatchRisk} from './batch-risk';
import {WeightRecords} from './weight-records';
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../lib/api';
import { Button, ErrorState, Field, InlinePending } from './ui';

type Caps = Record<string, unknown>;
type Weight = { name: string; type: string; line: string; enabled: boolean };
export function RecordAdvanced({ id, caps, canWrite, selected }: { id: string; caps: Caps; canWrite: boolean; selected: string[] }) {
  const {confirmRisk, riskDialog} = useBatchRisk();

  const client = useQueryClient();
  const [section, setSection] = useState<'groups' | 'logs' | 'weights' | 'aliases'>();
  const [group, setGroup] = useState('');
  const [alias, setAlias] = useState('');
  const [error, setError] = useState<unknown>();
  const groups = useQuery({ queryKey: ['record-groups', id], queryFn: () => api<{ items: { id: string; name: string }[] }>(`/domains/${id}/record-groups`), enabled: section === 'groups' });
  const logs = useQuery({ queryKey: ['provider-logs', id], queryFn: () => api<{ items: { time: string; message: string; ip?: string }[] }>(`/domains/${id}/record-logs`), enabled: section === 'logs' });
  const weights = useQuery({ queryKey: ['record-weights', id], queryFn: () => api<{ items: Weight[] }>(`/domains/${id}/weights`), enabled: section === 'weights' });
  const aliases = useQuery({ queryKey: ['provider-aliases', id], queryFn: () => api<{ items: { id: string; name: string }[] }>(`/domains/${id}/provider-aliases`), enabled: section === 'aliases' });
  const write = useMutation({ mutationFn: ({ path, method = 'PUT', data }: { path: string; method?: string; data?: unknown }) => confirmRisk(risk_confirmation => api(`/domains/${id}/${path}`, { method, json: risk_confirmation ? {...(data as object), risk_confirmation} : data })), onSuccess: () => { setError(undefined); client.invalidateQueries({ queryKey: ['records', id] }); client.invalidateQueries({ queryKey: ['record-weights', id] }); client.invalidateQueries({ queryKey: ['provider-aliases', id] }); }, onError: setError });
  const choices = ([
    ['groups', '记录分组', caps.groups],
    ['logs', '平台操作日志', caps.logs],
    ['weights', '权重分组', caps.weight_groups],
    ['aliases', '平台域名别名', caps.aliases],
  ] as const).filter(item => item[2]);
  if (!choices.length) return null;
  const current = section && {groups, logs, weights, aliases}[section];
  const emptyText = {
    groups: '暂无记录分组。可先在 DNS 平台创建分组。',
    logs: '暂无平台操作日志。变更后可刷新查看。',
    weights: '暂无权重分组。可在下方查询单条记录的权重。',
    aliases: canWrite ? '暂无平台域名别名。可在下方添加别名。' : '暂无平台域名别名。可联系域名管理员添加别名。',
  };
  const groupID = groups.data?.items.some(g => g.id === group) ? group : '';
  return <section className="card">
    {riskDialog}
    <div className="toolbar-group">{choices.map(([key, label]) =>
      <Button key={key} variant={section === key ? 'primary' : 'ghost'} aria-expanded={section === key}
        onClick={() => { setSection(section === key ? undefined : key); setError(undefined); }}>{label}</Button>
    )}</div>
    {error ? <ErrorState inline error={error} /> : current?.isError &&
      <ErrorState inline error={current.error} retry={() => current.refetch()} />}
    {current?.isPending && <InlinePending>正在加载</InlinePending>}
    {section && current?.isSuccess && !current.data.items.length && <p role="status">{emptyText[section]}</p>}
    {section === 'groups' && !!groups.data?.items.length && <>
      <Field label="平台分组" showSelection help={canWrite ? `分组变更应用到当前页选中的 ${selected.length} 条记录。` : undefined}>
        <select value={groupID} onChange={e => setGroup(e.target.value)}>
          <option value="">选择分组</option>
          {groups.data.items.map(g => <option key={g.id} value={g.id}>{`${g.name}（${g.id}）`}</option>)}
        </select>
      </Field>
      {canWrite && <Button disabled={!groupID || !selected.length} pending={write.isPending}
        onClick={() => write.mutate({ path: 'record-groups', data: { group_id: groupID, record_ids: selected } })}>应用分组</Button>}
    </>}
    {section === 'logs' && <>
      {!!logs.data?.items.length && <div className="table-scroll"><table className="responsive-table">
        <thead><tr><th>时间</th><th>操作</th><th>来源 IP</th></tr></thead>
        <tbody>{logs.data.items.map((l, i) => <tr key={i}>
          <td className="row-title">{l.time}</td>
          <td data-label="操作">{l.message}</td>
          <td data-label="来源 IP">{l.ip}</td>
        </tr>)}</tbody>
      </table></div>}
      {!logs.isError && <Button pending={logs.isFetching} onClick={() => logs.refetch()}>刷新平台日志</Button>}
    </>}
    {section === 'weights' && !!weights.data?.items.length && <div className="table-scroll"><table className="responsive-table">
        <thead><tr><th>主机</th><th>类型</th><th>线路</th><th>权重策略</th></tr></thead>
        <tbody>{weights.data.items.map((g, i) => <tr key={i}>
          <td className="row-title">{g.name}</td>
          <td data-label="类型">{g.type}</td>
          <td data-label="线路">{g.line}</td>
          <td data-label="权重策略"><label className="check-field"><input type="checkbox" aria-label={`${g.name} ${g.type} 权重分组`} checked={g.enabled} disabled={!canWrite || write.isPending} onChange={e => write.mutate({ path: 'weights', data: { ...g, enabled: e.target.checked } })} />启用</label></td>
        </tr>)}</tbody>
      </table></div>}
    {section === 'weights' && <WeightRecords domainID={id} canWrite={canWrite}/>}
    {section === 'aliases' && <>
      {!!aliases.data?.items.length && <div className="table-scroll"><table className="responsive-table">
        <thead><tr><th>平台别名</th>{canWrite && <th>操作</th>}</tr></thead>
        <tbody>{aliases.data.items.map(a => <tr key={a.id}>
          <td className="row-title">{a.name}</td>
          {canWrite && <td className="row-actions">
            <Button pending={write.isPending} onClick={() => write.mutate({ path: `provider-aliases/${encodeURIComponent(a.id)}`, method: 'DELETE' })}>删除别名</Button>
          </td>}
        </tr>)}</tbody>
      </table></div>}
      {canWrite && <form onSubmit={e => { e.preventDefault(); write.mutate({ path: 'provider-aliases', method: 'POST', data: { name: alias } }); }}>
        <Field label="新增平台别名"><input required value={alias} onChange={e => setAlias(e.target.value)} /></Field>
        <Button type="submit" pending={write.isPending}>添加别名</Button>
      </form>}
    </>}
  </section>;
}

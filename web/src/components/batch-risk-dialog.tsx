import * as Dialog from '@radix-ui/react-dialog';
import {X} from 'lucide-react';
import {useEffect, useState} from 'react';
import {formatTime} from '../lib/api';
import {useDialogFocus} from '../lib/dialog-focus';
import type {Review} from './batch-risk';
import {Button, IconButton, Pagination} from './ui';

const labels: Record<string, string> = {
  create: '新增', update: '更新', delete: '删除', enable: '启用', disable: '暂停', remark: '改备注', group: '改分组', weight: '改权重', zone_ttl: '整域 TTL',
};

export function RiskDialog({review, finish, domainLabels}: {
  review: Review;
  finish: (approved: boolean) => void;
  domainLabels?: ReadonlyMap<string, string>;
}) {
  const focus = useDialogFocus();
  const [checked, setChecked] = useState(false);
  const [page, setPage] = useState(1);
  const [expired, setExpired] = useState(false);
  useEffect(() => {
    const timer = window.setTimeout(() => setExpired(true), Math.max(0, Date.parse(review.expires_at) - Date.now()));
    return () => window.clearTimeout(timer);
  }, [review]);
  const rows = review.domains.flatMap(domain => domain.groups.map(group => ({domain, group})));
  const size = 50;
  function domainLabel({domain_id, domain}: Review['domains'][number]) {
    const label = domainLabels?.get(domain_id);
    // A local account label may qualify but never replace the server's review target.
    return label?.startsWith(`${domain} · `) ? label : domain;
  }
  return <Dialog.Root open onOpenChange={open => !open && finish(false)}>
    <Dialog.Portal>
      <Dialog.Overlay className="dialog-overlay" style={{zIndex: 52}}/>
      <Dialog.Content className="drawer" style={{zIndex: 53}} {...focus}>
        <div className="drawer-header">
          <div>
            <Dialog.Title>确认高风险批次</Dialog.Title>
            <Dialog.Description>本次涉及 {review.domains.length} 个域名、{rows.length} 个记录组。确认有效至 {formatTime(review.expires_at)}。</Dialog.Description>
          </div>
          <Dialog.Close asChild><IconButton label="关闭高风险确认"><X size={18}/></IconButton></Dialog.Close>
        </div>
        <div className="drawer-body" role="region" aria-label={`风险明细，第 ${page} 页`} tabIndex={-1}>
          {review.domains.filter(d => d.reasons.length).map(d => <div className="change-preview" key={d.domain_id}>
            <h3 className="mono">{domainLabel(d)}</h3>
            <ul>{d.reasons.map(reason => <li key={reason}>{reason}</li>)}</ul>
          </div>)}
          <div className="table-scroll"><table className="responsive-table">
            <thead><tr><th>操作</th><th>主机与域名</th><th>类型</th><th>线路</th></tr></thead>
            <tbody>{rows.slice((page-1)*size, page*size).map(({domain, group}, i) => <tr key={i}>
              <td className="row-title">{labels[group.operation] ?? group.operation}</td>
              <td className="mono" data-label="主机与域名">{group.name || '@'}<span className="cell-secondary">{domainLabel(domain)}</span></td>
              <td data-label="类型">{group.type}</td><td data-label="线路">{group.line || '默认'}</td>
            </tr>)}</tbody>
          </table></div>
          <Pagination page={page} pageSize={size} total={rows.length} onPage={setPage} resetDrawer/>
          {expired ? <p role="alert">确认已过期，请取消后重新提交。</p> :
            <label className="check-field"><input type="checkbox" checked={checked} onChange={e => setChecked(e.target.checked)}/>我已核对受影响的记录组和风险</label>}
        </div>
        <div className="drawer-footer">
          <Button onClick={() => finish(false)}>取消本次提交</Button>
          <Button variant="danger" disabled={!checked || expired} onClick={() => finish(true)}>确认高风险变更</Button>
        </div>
      </Dialog.Content>
    </Dialog.Portal>
  </Dialog.Root>;
}

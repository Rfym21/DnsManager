import {cleanup, fireEvent, render, screen, waitFor, within} from '@testing-library/react';
import {useState} from 'react';
import {afterEach, expect, it, vi} from 'vitest';
import type {Review} from './batch-risk';
import {RiskDialog} from './batch-risk-dialog';

function makeReview(count: number): Review {
  return {
    confirmation: 'test-review', expires_at: new Date(Date.now() + 60000).toISOString(),
    domains: [{
      domain_id: 'd', domain: 'example.test', reasons: ['涉及关键 MX 记录'],
      groups: Array.from({length: count}, (_, i) => ({
        operation: 'delete', name: `mail-${i + 1}`, type: 'MX', line: 'default',
      })),
    }],
  };
}

afterEach(cleanup);

it('核对标题与明细区分同名域账户，过时标签不能覆盖服务端域名', () => {
  const review = makeReview(1);
  const [first] = review.domains;
  review.domains.push({...first, domain_id: 'd2'}, {...first, domain_id: 'd3', domain: 'actual.test'});
  const labels = new Map([
    ['d', 'example.test · cloudflare · 账户 a'],
    ['d2', 'example.test · cloudflare · 账户 b'],
    ['d3', 'outdated.test · cloudflare · 账户 c'],
  ]);
  render(<RiskDialog review={review} finish={vi.fn()} domainLabels={labels}/>);
  const table = within(screen.getByRole('table'));
  for (const name of ['example.test · cloudflare · 账户 a', 'example.test · cloudflare · 账户 b', 'actual.test']) {
    expect(screen.getByRole('heading', {name})).toBeVisible();
    expect(table.getByText(name)).toBeVisible();
  }
  expect(screen.queryByText(/outdated\.test/)).toBeNull();
});

it('高风险核对前后翻页都回到正文顶部、聚焦新页并保留核对状态', async () => {
  const finish = vi.fn();
  render(<RiskDialog review={makeReview(100)} finish={finish}/>);
  const body = screen.getByRole('region', {name: '风险明细，第 1 页'});
  const checkbox = within(body).getByRole('checkbox');
  const confirm = screen.getByRole('button', {name: '确认高风险变更'});
  expect(confirm).toBeDisabled();
  for (const [button, page, name] of [['下一页', 2, 'mail-51'], ['上一页', 1, 'mail-1']] as const) {
    body.scrollTop = 2800;
    const change = within(body).getByRole('button', {name: button});
    change.focus();
    fireEvent.click(change);
    await waitFor(() => {
      expect(body).toHaveAccessibleName(`风险明细，第 ${page} 页`);
      expect(body).toHaveFocus();
      expect(body.scrollTop).toBe(0);
    });
    expect(body.querySelector('tbody tr')).toHaveTextContent(name);
    if (page === 2) fireEvent.click(checkbox);
    expect(checkbox).toBeChecked();
    expect(confirm).toBeEnabled();
  }
  expect(finish).not.toHaveBeenCalled();
});

it.each(['关闭按钮', 'Escape'])('高风险核对通过%s取消并归还焦点，已勾选也不会批准提交', async action => {
  const finish = vi.fn();
  const review = makeReview(1);
  function Form() {
    const [open, setOpen] = useState(false);
    return <>
      <button onClick={() => setOpen(true)}>提交批次</button>
      {open && <RiskDialog review={review} finish={approved => {
        finish(approved);
        setOpen(false);
      }}/>}
    </>;
  }
  render(<Form/>);
  const trigger = screen.getByRole('button', {name: '提交批次'});
  trigger.focus();
  fireEvent.click(trigger);
  const close = screen.getByRole('button', {name: '关闭高风险确认'});
  expect(close).toHaveFocus();
  fireEvent.click(screen.getByRole('checkbox'));
  if (action === 'Escape') fireEvent.keyDown(close, {key: 'Escape'});
  else fireEvent.click(close);
  await waitFor(() => expect(trigger).toHaveFocus());
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(finish).toHaveBeenCalledExactlyOnceWith(false);
});

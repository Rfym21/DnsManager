import {cleanup, fireEvent, render, screen, waitFor, within} from '@testing-library/react';
import {MemoryRouter} from 'react-router-dom';
import {afterEach, expect, it, vi} from 'vitest';
import type {DNSRecord} from '../lib/types';
import {SearchBatch} from './search-batch';

const domain = {
  id:'src', name:'example.test', ascii_name:'example.test', account_id:'account',
  provider_domain_id:'external', provider:'cloudflare', category:'', remark:'',
};
const displayName = 'example.test · Cloudflare · 华东';

function records(count: number): DNSRecord[] {
  return Array.from({length:count}, (_, i) => ({
    id:String(i + 1), type:'A', name:`edge-${i + 1}`, ttl:600, line:'default',
    value:`192.0.2.${i + 1}`, enabled:true, proxied:false,
  }));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('跨页保留单选，全选覆盖所有页的可操作记录，取消时清空其他页', async () => {
  const items = records(52);
  items[51].id = undefined;
  render(<MemoryRouter><SearchBatch domain={domain} displayName={displayName} records={items} canWrite/></MemoryRouter>);
  const title = screen.getByRole('heading', {name:displayName});
  const all = screen.getByLabelText(`选择 ${displayName} 全部搜索结果`);
  expect(screen.getByText('全选所有页（51 条）')).toBeVisible();
  expect(screen.getByText('edge-50')).toBeVisible();
  expect(screen.queryByText('edge-51')).toBeNull();
  fireEvent.click(screen.getByLabelText(`选择搜索记录 ${displayName} A edge-1`));
  expect(all).toBePartiallyChecked();
  fireEvent.click(screen.getByLabelText('下一页'));
  await waitFor(() => expect(title).toHaveFocus());
  const last = screen.getByLabelText(`选择搜索记录 ${displayName} A edge-51`);
  const unavailable = screen.getByLabelText(`选择搜索记录 ${displayName} A edge-52`);
  expect(unavailable).toBeDisabled();
  fireEvent.click(last);
  expect(screen.getByText('编辑已选 2 条')).toBeEnabled();
  fireEvent.click(all);
  expect(all).toBeChecked();
  expect(unavailable).not.toBeChecked();
  expect(screen.getByText('编辑已选 51 条')).toBeEnabled();
  fireEvent.click(screen.getByText('取消选择'));
  expect(last).not.toBeChecked();
  fireEvent.click(screen.getByLabelText('上一页'));
  expect(screen.getByLabelText(`选择搜索记录 ${displayName} A edge-1`)).not.toBeChecked();
  expect(screen.getByText('编辑已选 0 条')).toBeDisabled();
});

it('批量编辑展示完整目标，保留跨页草稿，定位校验失败的记录后提交所有页', async () => {
  const writes: {domain_ids:string[]; records:DNSRecord[]}[] = [];
  vi.stubGlobal('fetch', vi.fn(async (url:string, init:RequestInit) => {
    if (url.endsWith('/capabilities')) {
      return Response.json({capabilities:{record_types:['A']}, lines:[{id:'default',name:'默认'}], min_ttl:1});
    }
    if (url !== '/api/v1/record-batches') throw new Error('unexpected request');
    writes.push(JSON.parse(String(init.body)));
    return Response.json({job:{id:'queued'}});
  }));
  render(<MemoryRouter><SearchBatch domain={domain} displayName={displayName} records={records(11)} canWrite/></MemoryRouter>);
  fireEvent.click(screen.getByLabelText(`选择 ${displayName} 全部搜索结果`));
  fireEvent.click(screen.getByText('编辑已选 11 条'));
  const drawer = within(await screen.findByRole('dialog', {name:'批量编辑'}));
  expect(drawer.getByText(displayName)).toBeVisible();
  const submit = drawer.getByText('确认 11 条变更');
  await waitFor(() => expect(submit).toBeEnabled());
  expect(drawer.queryByLabelText('第 11 条记录值')).toBeNull();
  fireEvent.change(drawer.getByLabelText('第 1 条记录值'), {target:{value:'192.0.2.201'}});
  fireEvent.click(drawer.getByLabelText('下一页'));
  fireEvent.change(drawer.getByLabelText('第 11 条记录值'), {target:{value:''}});
  fireEvent.click(drawer.getByLabelText('上一页'));
  expect(drawer.getByLabelText('第 1 条记录值')).toHaveValue('192.0.2.201');
  fireEvent.click(submit);
  expect(await drawer.findByText(/第 11 条记录：主机记录与记录值不能为空/)).toBeVisible();
  expect(writes).toHaveLength(0);
  fireEvent.change(drawer.getByLabelText('第 11 条记录值'), {target:{value:'192.0.2.211'}});
  fireEvent.click(submit);
  expect(await screen.findByText('查看真实任务结果')).toHaveAttribute('href','/jobs/queued');
  expect(writes).toHaveLength(1);
  expect(writes[0].domain_ids).toEqual(['src']);
  expect(writes[0].records).toHaveLength(11);
  expect(writes[0].records[0]).toMatchObject({id:'1',value:'192.0.2.201'});
  expect(writes[0].records[10]).toMatchObject({id:'11',value:'192.0.2.211'});
});

it('只读结果可翻页并保留 TXT 空白，不显示选择和批量编辑控件', () => {
  const items = records(51);
  items[50] = {...items[50], type:'TXT', value:' line 1\n  line 2 '};
  render(<MemoryRouter><SearchBatch domain={domain} records={items} canWrite={false}/></MemoryRouter>);
  expect(screen.queryByRole('checkbox')).toBeNull();
  expect(screen.queryByText(/编辑已选/)).toBeNull();
  fireEvent.click(screen.getByLabelText('下一页'));
  expect(screen.getByText('line 1 line 2')).toHaveClass('record-value');
  expect(screen.getByText('line 1 line 2').textContent).toBe(items[50].value);
});

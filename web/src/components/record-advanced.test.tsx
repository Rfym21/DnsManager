import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {cleanup, fireEvent, render, screen, waitFor} from '@testing-library/react';
import {afterEach, expect, it, vi} from 'vitest';
import {api} from '../lib/api';
import {RecordAdvanced} from './record-advanced';

vi.mock('../lib/api', async original => ({...await original<object>(), api: vi.fn()}));
afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});

function openSection(name: string, caps: Record<string, boolean>, canWrite = false) {
  const client = new QueryClient({defaultOptions: {queries: {retry: false}}});
  render(<QueryClientProvider client={client}>
    <RecordAdvanced id="src" caps={caps} canWrite={canWrite} selected={['r1']}/>
  </QueryClientProvider>);
  fireEvent.click(screen.getByRole('button', {name}));
}

it('distinguishes an empty read-only alias list from loading and write access', async () => {
  vi.mocked(api).mockResolvedValue({items: []});
  openSection('平台域名别名', {aliases: true});
  expect(screen.getByRole('status')).toHaveTextContent('正在加载');
  expect(await screen.findByText(/暂无平台域名别名/)).toHaveTextContent('联系域名管理员');
  expect(screen.queryByRole('table')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', {name: '添加别名'})).not.toBeInTheDocument();
  expect(screen.queryByLabelText('新增平台别名')).not.toBeInTheDocument();
});

it('does not leave an empty action column on a read-only alias table', async () => {
  vi.mocked(api).mockResolvedValue({items: [{id: 'a1', name: 'shop.example.test'}]});
  openSection('平台域名别名', {aliases: true});
  expect(await screen.findByRole('cell', {name: 'shop.example.test'})).toBeVisible();
  expect(screen.getAllByRole('columnheader')).toHaveLength(1);
  expect(screen.queryByRole('button', {name: '删除别名'})).not.toBeInTheDocument();
});

it('keeps the add form usable and replaces the empty notice when an alias appears', async () => {
  const name = 'shop.example.test';
  vi.mocked(api).mockResolvedValueOnce({items: []}).mockResolvedValueOnce({ok: true})
    .mockResolvedValueOnce({items: [{id: 'a1', name}]});
  openSection('平台域名别名', {aliases: true}, true);
  expect(await screen.findByText(/暂无平台域名别名/)).toHaveTextContent('下方添加');
  fireEvent.change(screen.getByLabelText('新增平台别名'), {target: {value: name}});
  fireEvent.click(screen.getByRole('button', {name: '添加别名'}));
  expect(await screen.findByRole('cell', {name})).toBeVisible();
  expect(screen.queryByText(/暂无平台域名别名/)).not.toBeInTheDocument();
  expect(api).toHaveBeenCalledWith('/domains/src/provider-aliases', {method: 'POST', json: {name}});
});

it('shows only the current panel error, and does not mistake failure for an empty response', async () => {
  vi.mocked(api).mockRejectedValueOnce(new Error('读取分组失败')).mockRejectedValueOnce(new Error('读取别名失败'));
  openSection('记录分组', {groups: true, aliases: true});
  expect(await screen.findByRole('alert')).toHaveTextContent('读取分组失败');
  fireEvent.click(screen.getByRole('button', {name: '平台域名别名'}));
  expect(await screen.findByRole('alert')).toHaveTextContent('读取别名失败');
  expect(screen.queryByText(/暂无平台域名别名/)).not.toBeInTheDocument();
  vi.mocked(api).mockResolvedValueOnce({items: []});
  fireEvent.click(screen.getByRole('button', {name: '重试'}));
  expect(await screen.findByText(/暂无平台域名别名/)).toBeVisible();
  expect(api).toHaveBeenLastCalledWith('/domains/src/provider-aliases');
});

it('keeps the appropriate next actions when groups, weights and logs are empty', async () => {
  vi.mocked(api).mockResolvedValue({items: []});
  openSection('记录分组', {groups: true, weight_groups: true, logs: true}, true);
  expect(await screen.findByText(/暂无记录分组/)).toBeVisible();
  expect(screen.queryByLabelText('平台分组')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', {name: '应用分组'})).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', {name: '权重分组'}));
  expect(await screen.findByText(/暂无权重分组/)).toBeVisible();
  expect(screen.getByRole('button', {name: '加载记录权重'})).toBeEnabled();
  fireEvent.click(screen.getByRole('button', {name: '平台操作日志'}));
  expect(await screen.findByText(/暂无平台操作日志/)).toBeVisible();
  expect(screen.queryByRole('table')).not.toBeInTheDocument();
  vi.mocked(api).mockResolvedValueOnce({items: [{time: '2026-12-05', message: '记录已更新'}]});
  fireEvent.click(screen.getByRole('button', {name: '刷新平台日志'}));
  expect(await screen.findByText('记录已更新')).toBeVisible();
  expect(screen.queryByText(/暂无平台操作日志/)).not.toBeInTheDocument();
});

it('shows the full selected group and applies its ID when only the suffix differs', async () => {
  const prefix = 'region-gateway-'.repeat(8);
  const items = [{id: '41', name: prefix + '华北'}, {id: '42', name: prefix + '华南'}];
  vi.mocked(api).mockResolvedValueOnce({items}).mockResolvedValueOnce({ok: true});
  openSection('记录分组', {groups: true}, true);
  const select = await screen.findByRole('combobox', {name: '平台分组'});
  const apply = screen.getByRole('button', {name: '应用分组'});
  expect(apply).toBeDisabled();
  for (const {id, name} of items) {
    fireEvent.change(select, {target: {value: id}});
    expect(screen.getByText(`${name}（${id}）`, {selector: 'span'})).toBeVisible();
  }
  fireEvent.click(apply);
  await waitFor(() => expect(api).toHaveBeenCalledWith('/domains/src/record-groups', {
    method: 'PUT', json: {group_id: '42', record_ids: ['r1']},
  }));
});

it('disables group changes when the selected group is absent after a refresh', async () => {
  vi.mocked(api).mockResolvedValueOnce({items: [{id: '41', name: '华北'}]})
    .mockResolvedValueOnce({items: [{id: '42', name: '华南'}]});
  openSection('记录分组', {groups: true}, true);
  const toggle = screen.getByRole('button', {name: '记录分组'});
  fireEvent.change(await screen.findByRole('combobox'), {target: {value: '41'}});
  expect(screen.getByRole('button', {name: '应用分组'})).toBeEnabled();
  fireEvent.click(toggle);
  fireEvent.click(toggle);
  await screen.findByRole('option', {name: /华南/});
  expect(screen.getByRole('combobox')).toHaveValue('');
  expect(screen.getByRole('button', {name: '应用分组'})).toBeDisabled();
});

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { SmartRecords } from './smart-records';

const domains = ['src', 'dst'].map(id => ({
  id, account_id: 'account-' + id, name: 'example.test', ascii_name: 'example.test',
  provider_domain_id: id, provider: 'cloudflare', category: '', remark: '',
}));
const entries = Array.from({ length: 51 }, (_, i) => `node-${i + 1} 192.0.2.${i + 1}`).join('\n');

function renderPreview(text: string) {
  render(<MemoryRouter><QueryClientProvider client={new QueryClient()}>
    <SmartRecords domains={domains} initialDomain="src"/>
  </QueryClientProvider></MemoryRouter>);
  fireEvent.change(screen.getByLabelText('智能解析内容'), { target: { value: text } });
  fireEvent.click(screen.getByText('预览智能解析'));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('同名同平台域名显示不同账户，翻页聚焦预览首部，编辑后回到首页', async () => {
  renderPreview(entries);
  const select = screen.getByLabelText('智能解析默认域名') as HTMLSelectElement;
  const source = select.options[1].text;
  expect(source).not.toBe(select.options[2].text);
  expect(select.closest('label')?.querySelector('.field-selection')).toHaveTextContent(source);
  expect(screen.getAllByText(source, { selector: 'td' })).toHaveLength(50);
  expect(screen.queryByText('node-51')).toBeNull();
  fireEvent.click(screen.getByLabelText('下一页'));
  const secondPage = screen.getByRole('region', { name: '智能解析预览，第 2 页' });
  await waitFor(() => expect(secondPage).toHaveFocus());
  expect(within(secondPage).getByText('node-51')).toBeVisible();
  expect(screen.queryByText('node-1')).toBeNull();
  expect(screen.getByLabelText('下一页')).toBeDisabled();
  fireEvent.change(select, { target: { value: 'dst' } });
  expect(screen.queryByRole('table')).toBeNull();
  fireEvent.click(screen.getByText('预览智能解析'));
  expect(screen.getByText('node-1')).toBeVisible();
  expect(screen.getByLabelText('上一页')).toBeDisabled();
  expect(screen.getAllByText(select.options[2].text, { selector: 'td' })).toHaveLength(50);
});

it('第二页提交失败后聚焦错误，重试提交全部记录并清除提示', async () => {
  let attempts = 0;
  const batches: { domain_ids: string[]; records: { name: string }[] }[] = [];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    if (url === '/api/v1/domains/src/capabilities') {
      if (++attempts === 1) return Response.json({ message: '获取平台能力失败' }, { status: 503 });
      return Response.json({ capabilities: { record_types: ['A'] }, lines: [{ id: 'default', name: '默认' }], min_ttl: 1 });
    }
    if (url !== '/api/v1/record-batches') throw new Error('unexpected request');
    batches.push(JSON.parse(String(init.body)));
    return Response.json({ job: { id: 'queued' } });
  }));
  renderPreview(entries);
  fireEvent.click(screen.getByLabelText('下一页'));
  const submit = screen.getByRole('button', { name: '确认提交 51 条记录' });
  fireEvent.click(submit);
  const alert = await screen.findByRole('alert');
  expect(alert).toHaveTextContent('获取平台能力失败');
  await waitFor(() => expect(alert).toHaveFocus());
  expect(screen.getByText('node-51')).toBeVisible();
  expect(batches).toHaveLength(0);
  fireEvent.click(submit);
  expect(await screen.findByRole('link')).toHaveAttribute('href', '/jobs/queued');
  expect(screen.queryByRole('alert')).toBeNull();
  expect(batches).toHaveLength(1);
  expect(batches[0].domain_ids).toEqual(['src']);
  expect(batches[0].records.map(row => row.name)).toEqual(Array.from({ length: 51 }, (_, i) => `node-${i + 1}`));
  expect(submit).toBeDisabled();
});

it('短批次无需分页，TXT 预览保留原始空白', () => {
  renderPreview('www 192.0.2.1');
  const value = 'v=txt1   original  text';
  fireEvent.change(screen.getByLabelText('智能解析内容'), { target: { value: 'www' } });
  fireEvent.change(screen.getByLabelText('智能解析类型'), { target: { value: 'TXT' } });
  fireEvent.change(screen.getByLabelText('智能解析默认值'), { target: { value } });
  fireEvent.click(screen.getByText('预览智能解析'));
  const cell = screen.getByText(value, { normalizer: text => text });
  expect(cell).toHaveClass('record-value');
  expect(screen.queryByLabelText('下一页')).toBeNull();
});

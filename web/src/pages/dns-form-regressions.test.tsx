import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AuthProvider } from '../lib/context';
import { DomainsPage } from './domains';
import { RecordsPage } from './records';
import { ToolsPage } from './tools';

const domainA = { id: 'A', name: 'a.test', provider: 'cloudflare' };
const domainB = { id: 'B', name: 'b.test', provider: 'huawei' };
const excelResult = {
  source: { filename: 'records.xlsx', sheet: 'Sheet1', domain_id: 'A', domain_name: 'a.test', rows: 1 },
  items: [{ name: 'www', type: 'A', value: '192.0.2.1', ttl: 300, line: 'default', enabled: true, proxied: false, valid: true }],
  issues: [], warnings: [],
};

// Keep the actual API client, request serialization, authentication, and page components.
// No request, including an unexpected one, may reach the network.
function mount(path: string, domainID?: string) {
  const writes: { path: string; body: Record<string, unknown> }[] = [];
  const previews: { target: FormDataEntryValue | null; resolve: (response: Response) => void }[] = [];
  const fetchStub = vi.fn(async (input: string, init?: RequestInit) => {
    const url = new URL(input, 'https://local.test');
    const route = url.pathname;
    if (route === '/api/v1/record-imports/preview' && init?.method === 'POST') {
      const target = (init.body as FormData).get('domain_id');
      return new Promise<Response>(resolve => { previews.push({ target, resolve }); });
    }
    if (init?.method === 'POST') {
      writes.push({ path: route, body: JSON.parse(String(init.body)) });
      if (route === '/api/v1/domain-batches') return Response.json({ items: [], succeeded: 1, failed: 0 });
      if (route === '/api/v1/record-batches') return Response.json({ job: { id: 'mock-job' } });
      if (route === '/api/v1/domains/A/records') return Response.json({ id: 'created' });
    }
    switch (route) {
      case '/api/v1/auth/me': return Response.json({ user: { id: 'admin', role: 'admin' }, domain_id: domainID });
      case '/api/v1/domains': return Response.json({
        items: url.searchParams.has('page') ? [url.searchParams.get('page') === '2' ? domainB : domainA] : [domainA, domainB],
        pagination: { total: 51 },
      });
      case '/api/v1/domains/A': return Response.json(domainA);
      case '/api/v1/domains/A/capabilities': return Response.json({
        capabilities: { record_types: ['A', 'MX'] }, min_ttl: 1, lines: [{ id: 'default', name: '默认' }],
      });
      case '/api/v1/domains/A/dates': return Response.json({ expiry_notice_enabled: false });
      case '/api/v1/domains/A/records':
      case '/api/v1/providers':
      case '/api/v1/accounts':
      case '/api/v1/objects/categories': return Response.json({ items: [] });
      default: throw new Error('Unexpected mock request ' + input);
    }
  });
  vi.stubGlobal('fetch', fetchStub);
  const router = createMemoryRouter([
    { path: '/domains', element: <DomainsPage /> },
    { path: '/domains/:id', element: <RecordsPage /> },
    { path: '/tools', element: <ToolsPage /> },
    { path: '/jobs/:id', element: <div>Mock job</div> },
  ], { initialEntries: [path] });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 20_000 } } });
  render(<QueryClientProvider client={client}><AuthProvider><RouterProvider router={router} /></AuthProvider></QueryClientProvider>);
  return {
    writes, router, client, previews,
    async releasePreview(index = 0, result: unknown = excelResult) {
      await act(async () => { previews[index].resolve(Response.json(result)); });
    },
  };
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('收起筛选保留已选条件，清除空结果的筛选后恢复域名列表', async () => {
  const { client, router } = mount('/domains?page=2&sort=expires_at');
  fireEvent.click(await screen.findByLabelText('选择域名 b.test'));
  const toggle = screen.getByRole('button', { name: '筛选与排序，已启用 1 项' });
  expect(toggle).toHaveAttribute('aria-expanded', 'false');
  fireEvent.click(toggle);
  const fields = document.getElementById(toggle.getAttribute('aria-controls')!)!;
  expect(toggle).toHaveAttribute('aria-expanded', 'true');
  expect(within(fields).getByLabelText('域名排序')).toHaveValue('expires_at');
  fireEvent.change(within(fields).getByLabelText('到期状态'), { target: { value: 'expired' } });
  await screen.findByLabelText('选择域名 a.test');
  expect(screen.queryByLabelText('批量操作')).toBeNull();
  fireEvent.click(toggle);
  expect(toggle).toHaveAttribute('aria-expanded', 'false');
  expect(toggle).toHaveAccessibleName('筛选与排序，已启用 2 项');
  expect(router.state.location.search).toBe('?sort=expires_at&expiry_status=expired');
  client.setQueryData(['domains', 'sort=expires_at&expiry_status=expired'], { items: [] });
  fireEvent.click(await screen.findByRole('button', { name: '清除筛选' }));
  expect(await screen.findByRole('link', { name: 'a.test' })).toHaveAttribute('href', '/domains/A');
  expect(toggle).toHaveAccessibleName('筛选与排序');
  expect(router.state.location.search).toBe('');
});

it('连续调整筛选和排序时合并条件，历史导航后沿用当前地址', async () => {
  const { router } = mount('/domains?page=2');
  await screen.findByLabelText('选择域名 b.test');
  fireEvent.click(screen.getByRole('button', { name: '筛选与排序' }));
  await act(async () => {
    fireEvent.change(screen.getByLabelText('到期状态'), { target: { value: 'valid' } });
    fireEvent.change(screen.getByLabelText('域名排序'), { target: { value: 'expires_at' } });
  });
  expect(router.state.location.search).toBe('?expiry_status=valid&sort=expires_at');
  await act(async () => { await router.navigate('/domains?category=test'); });
  fireEvent.change(screen.getByLabelText('到期状态'), { target: { value: 'unknown' } });
  await waitFor(() => expect(router.state.location.search).toBe('?category=test&expiry_status=unknown'));
});

it('长域名只渲染一组勾选与操作，并保留备注、提醒和授权链接', async () => {
  const { client } = mount('/domains');
  await screen.findByLabelText('选择域名 a.test');
  const name = 'long-'.repeat(10) + 'host.example.test';
  client.setQueryData(['domains', ''], { items: [
    { ...domainA, name, remark: '业务站点', expiry_notice_enabled: true, permissions: ['dns:read'] },
    { ...domainB, permissions: ['dns:read', 'dns:restricted'] },
  ] });
  const link = await screen.findByRole('link', { name });
  const row = within(link.closest('tr')!);
  expect(row.getByRole('link', { name: '记录' })).toHaveAttribute('href', link.getAttribute('href'));
  expect(row.getByRole('link', { name: '快照' })).toHaveAttribute('href', '/snapshots?domainId=A');
  expect(row.getByRole('link', { name: '拓扑' })).toHaveAttribute('href', '/topology?domainId=A');
  expect(row.getByText('提醒已开启')).toBeInTheDocument();
  expect(row.getByText('业务站点')).toBeInTheDocument();
  expect(row.getByRole('button', { name: '编辑 ' + name })).toBeEnabled();
  expect(row.getByRole('button', { name: '移除 ' + name })).toBeEnabled();
  expect(screen.getAllByRole('link', { name: '快照' })).toHaveLength(1);
  fireEvent.click(screen.getByText('全选本页'));
  expect(screen.getByLabelText('选择域名 ' + name)).toBeChecked();
  expect(screen.getByLabelText('选择域名 b.test')).toBeChecked();
});

it('单域会话不展示全选、管理或跨域入口', async () => {
  const { client } = mount('/domains', 'A');
  await screen.findByRole('link', { name: 'a.test' });
  client.setQueryData(['domains', ''], { items: [{ ...domainA, remark: '单域测试', permissions: ['dns:read'] }] });
  await screen.findByText('单域测试');
  expect(screen.getByRole('link', { name: '记录' })).toHaveAttribute('href', '/domains/A');
  expect(screen.queryByRole('checkbox')).toBeNull();
  expect(screen.queryByRole('button', { name: /添加域名|编辑|移除/ })).toBeNull();
  expect(screen.queryByRole('link', { name: /快照|拓扑/ })).toBeNull();
});

it('解析记录可清除收起的线路筛选，长记录值保留复制和批量选择入口', async () => {
  const { client, router } = mount('/domains/A?line=default');
  expect(await screen.findByText('没有匹配记录')).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: '清除筛选' }));
  await screen.findByText('还没有解析记录');
  expect(router.state.location.search).toBe('');
  const value = 'test-value-'.repeat(20);
  client.setQueryData(['records', 'A', ''], { items: [
    { id: 'item', name: 'www', type: 'TXT', value, line: '默认', enabled: true, ttl: 300 },
  ] });
  const row = within((await screen.findByText(value)).closest('tr')!);
  expect(row.getByRole('button', { name: '复制 www 记录值' })).toBeEnabled();
  expect(row.getByRole('button', { name: '详情 TXT www' })).toBeEnabled();
  fireEvent.click(screen.getByText('全选本页'));
  expect(row.getByLabelText('选择 TXT www')).toBeChecked();
  expect(screen.getByText('已选择当前页 1 条')).toBeInTheDocument();
});

it('后退到第 1 页后，批量删除只发送当前页重新勾选的域名', async () => {
  const { router, writes } = mount('/domains');
  await screen.findByLabelText('选择域名 a.test');
  fireEvent.click(screen.getByLabelText('下一页'));
  fireEvent.click(await screen.findByLabelText('选择域名 b.test'));
  await act(async () => { await router.navigate(-1); });
  fireEvent.click(await screen.findByLabelText('选择域名 a.test'));
  expect(screen.queryByLabelText('选择域名 b.test')).toBeNull();
  fireEvent.change(screen.getByLabelText('批量操作'), { target: { value: 'delete' } });
  fireEvent.click(screen.getByText('执行所选操作'));
  fireEvent.click(await screen.findByText('确认删除'));
  await waitFor(() => expect(writes).toHaveLength(1));
  expect(writes[0]).toMatchObject({ path: '/api/v1/domain-batches', body: { operation: 'delete', ids: ['A'] } });
});

it('后台刷新缩小选择时关闭原确认框，重新确认只提交留在页面上的记录', async () => {
  const { client, writes } = mount('/domains');
  await screen.findByLabelText('选择域名 a.test');
  client.setQueryData(['domains', ''], { items: [domainA, domainB] });
  await screen.findByLabelText('选择域名 b.test');
  fireEvent.click(screen.getByLabelText('选择当前页全部域名'));
  fireEvent.change(screen.getByLabelText('批量操作'), { target: { value: 'delete' } });
  fireEvent.click(screen.getByText('执行所选操作'));
  expect(await screen.findByText('确认删除')).toBeInTheDocument();
  client.setQueryData(['domains', ''], { items: [domainA] });
  await waitFor(() => expect(screen.queryByText('确认删除')).toBeNull());
  expect(writes).toHaveLength(0);
  expect(screen.getByLabelText('选择域名 a.test')).toBeChecked();
  fireEvent.click(screen.getByText('执行所选操作'));
  fireEvent.click(await screen.findByText('确认删除'));
  await waitFor(() => expect(writes).toHaveLength(1));
  expect(writes[0].body.ids).toEqual(['A']);
});

it('前进到不同筛选条件时，即使同一域名仍在页内也不保留勾选', async () => {
  const { router } = mount('/domains');
  await screen.findByLabelText('选择域名 a.test');
  await act(async () => { await router.navigate('/domains?search=test'); });
  await screen.findByLabelText('选择域名 a.test');
  await act(async () => { await router.navigate(-1); });
  fireEvent.click(await screen.findByLabelText('选择域名 a.test'));
  await act(async () => { await router.navigate(1); });
  expect(await screen.findByLabelText('选择域名 a.test')).not.toBeChecked();
  expect(screen.queryByLabelText('批量操作')).toBeNull();
});

async function startPreview() {
  const app = mount('/tools');
  const target = screen.getByLabelText('Excel 导入目标域名');
  await within(target).findByRole('option', { name: 'a.test' });
  fireEvent.change(target, { target: { value: 'A' } });
  const upload = screen.getByLabelText('读取文件');
  fireEvent.change(upload, { target: { files: [new File(['fixture'], 'records.xlsx')] } });
  await screen.findByText(/正在读取首个工作表/);
  return { ...app, target, upload };
}

describe('Excel 预览请求尚未完成时变更输入', () => {
  it('清空导入目标后，旧响应不能重新启用向 A 提交的操作', async () => {
    const { target, releasePreview, writes } = await startPreview();
    fireEvent.change(target, { target: { value: '' } });
    expect(target).toHaveValue('');
    await releasePreview();
    const submit = screen.queryByRole('button', { name: /提交 1 项变更/ });
    if (submit) await act(async () => { fireEvent.click(submit); });
    expect(writes).toEqual([]);
    if (submit) expect(submit).toBeDisabled();
  });

  it('手工输入替代 Excel 后，忽略旧响应并恢复上传与校验', async () => {
    const { upload, target, previews, releasePreview } = await startPreview();
    const input = screen.getByLabelText('记录内容');
    const text = 'www\tA\t192.0.2.2';
    fireEvent.change(input, { target: { value: text } });
    await releasePreview();
    expect(input).toHaveValue(text);
    expect.soft(upload).toBeEnabled();
    expect.soft(screen.getByText('校验并预览')).toBeEnabled();
    expect(screen.queryByText(/正在读取首个工作表/)).toBeNull();
    fireEvent.change(target, { target: { value: 'B' } });
    expect(previews).toHaveLength(1);
    expect(input).toHaveValue(text);
  });

  it('A 的预览晚于 B 返回时，保留 B 的多值记录和暂停状态', async () => {
    const { target, releasePreview, previews, writes } = await startPreview();
    fireEvent.change(target, { target: { value: 'B' } });
    expect(previews.map(p => p.target)).toEqual(['A', 'B']);
    const values = ['192.0.2.2', '192.0.2.3'];
    await releasePreview(1, {
      ...excelResult,
      source: { ...excelResult.source, domain_id: 'B', domain_name: 'b.test' },
      items: [{ ...excelResult.items[0], value: values[0], values, enabled: false, metadata: { ignored: true } }],
    });
    await releasePreview(0);
    for (const value of values) expect(screen.getByText(value)).toBeInTheDocument();
    expect(screen.getByText('已暂停')).toBeInTheDocument();
    fireEvent.click(screen.getByText('提交 1 项变更'));
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(writes[0]).toMatchObject({
      path: '/api/v1/record-batches',
      body: { domain_ids: ['B'], operation: 'create', records: [{ values, enabled: false }] },
    });
    expect(writes[0].body.records).not.toContainEqual(expect.objectContaining({ metadata: expect.anything() }));
  });

  it('预览和提交保留平台代理状态', async () => {
    const { releasePreview, writes } = await startPreview();
    await releasePreview(0, { ...excelResult, items: [{ ...excelResult.items[0], proxied: true }] });
    expect(screen.getByText('平台代理')).toBeInTheDocument();
    fireEvent.click(screen.getByText('提交 1 项变更'));
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(writes[0].body.records).toMatchObject([{ proxied: true }]);
  });
});

it.each([0, 20])('新增 MX 提交界面显示的优先级 %i（0 保持默认）', async priority => {
  const { writes } = mount('/domains/A');
  const add = (await screen.findAllByText('新增记录'))[0];
  await waitFor(() => expect(add).toBeEnabled());
  fireEvent.click(add);
  const form = within(await screen.findByRole('dialog'));
  fireEvent.change(form.getByLabelText('记录类型'), { target: { value: 'MX' } });
  fireEvent.change(form.getByLabelText('主机记录'), { target: { value: '@' } });
  fireEvent.change(form.getByLabelText('记录值'), { target: { value: 'mail.a.test' } });
  expect(form.getByLabelText('优先级')).toHaveValue(0);
  if (priority !== 0) fireEvent.change(form.getByLabelText('优先级'), { target: { value: String(priority) } });
  fireEvent.click(form.getByText('确认保存'));
  await waitFor(() => expect(writes.length > 0 || !!form.queryByRole('alert')).toBe(true));
  expect(form.queryByRole('alert')?.textContent).toBeUndefined();
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    path: '/api/v1/domains/A/records', body: { type: 'MX', name: '@', value: 'mail.a.test', priority },
  });
});

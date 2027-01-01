import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import type { Schemas } from '../generated/contracts';
import { SettingsEditor } from './settings-editor';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

async function renderEditor(failFirstSave = false) {
  let items: Schemas['SettingsItems'] = {
    site: { name: '测试实例' },
    deployment_security: {
      allowed_directories: ['/exports/first'],
      remote_allowed_directories: ['/srv/first'],
      hook_timeout_seconds: 45,
      allow_trusted_hooks: false,
    },
  };
  const submissions: Schemas['SettingsItems'][] = [];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    if (url !== '/api/v1/settings') throw new Error('unexpected request');
    if (init.method === 'GET') return Response.json({ items });
    if (init.method !== 'PUT') throw new Error('unexpected method');
    const changes = JSON.parse(String(init.body)).items;
    submissions.push(changes);
    if (failFirstSave && submissions.length === 1) {
      return Response.json({ message: '目录不可用' }, { status: 400 });
    }
    items = { ...items, ...changes };
    return Response.json({ ok: true });
  }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><SettingsEditor /></QueryClientProvider>);
  await screen.findByDisplayValue('测试实例');
  return {
    local: screen.getByLabelText('本地部署目录'),
    remote: screen.getByLabelText('远程部署目录'),
    save: screen.getByRole('button', { name: '保存设置' }),
    submissions,
  };
}

it('两个部署目录框保留输入中的换行和空格，提交时才清理空行，失败后可以原样重试', async () => {
  const { local, remote, save, submissions } = await renderEditor(true);
  for (const [field, prefix] of [[local, '/exports'], [remote, '/srv']] as const) {
    expect(field).toHaveValue(prefix + '/first');
    fireEvent.change(field, { target: { value: prefix + '/first\n' } });
    expect(field).toHaveValue(prefix + '/first\n');
    fireEvent.change(field, { target: { value: prefix + '/first  \n  \n  ' + prefix + '/second dir \n' } });
  }
  fireEvent.click(screen.getByLabelText('允许管理员配置部署前后命令'));
  fireEvent.click(save);
  expect(await screen.findByRole('alert')).toHaveTextContent('目录不可用');
  expect(local).toHaveValue('/exports/first  \n  \n  /exports/second dir \n');
  expect(remote).toHaveValue('/srv/first  \n  \n  /srv/second dir \n');
  expect(submissions).toEqual([{ deployment_security: {
    allowed_directories: ['/exports/first', '/exports/second dir'],
    remote_allowed_directories: ['/srv/first', '/srv/second dir'],
    hook_timeout_seconds: 45,
    allow_trusted_hooks: true,
  } }]);

  fireEvent.click(save);
  await waitFor(() => expect(local).toHaveValue('/exports/first\n/exports/second dir'));
  expect(remote).toHaveValue('/srv/first\n/srv/second dir');
  expect(screen.queryByRole('alert')).toBeNull();
  expect(submissions).toHaveLength(2);
  expect(submissions[1]).toEqual(submissions[0]);
  expect(save).toBeDisabled();
});

it('仅输入空白行可清空目录列表，保留未编辑的远程部署及命令选项', async () => {
  const { local, save, submissions } = await renderEditor();
  fireEvent.change(local, { target: { value: '   \n\n \n' } });
  fireEvent.click(save);
  await waitFor(() => expect(local).toHaveValue(''));
  expect(submissions).toEqual([{ deployment_security: {
    allowed_directories: [],
    remote_allowed_directories: ['/srv/first'],
    hook_timeout_seconds: 45,
    allow_trusted_hooks: false,
  } }]);
});

it('单独修改实例名称时不提交部署配置', async () => {
  const { save, submissions } = await renderEditor();
  fireEvent.change(screen.getByLabelText('实例名称'), { target: { value: '新实例' } });
  fireEvent.click(save);
  await screen.findByText('设置已同步');
  expect(submissions).toEqual([{ site: { name: '新实例' } }]);
});

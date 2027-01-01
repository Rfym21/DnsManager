import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { AuthProvider } from '../lib/context';
import { DomainsPage } from './domains';

const accounts = ['东区', '西区'].map((region, index) => ({
  id: 'account-' + index,
  name: '跨区域业务平台账户'.repeat(5) + region,
  provider: 'cloudflare',
}));
const domains = accounts.map((account, index) => ({
  id: 'domain-' + index,
  account_id: account.id,
  provider: account.provider,
  name: 'customer-gateway-'.repeat(3) + 'edge.regional-service-' + index + '.test',
}));

function mountDomains() {
  vi.stubGlobal('fetch', async (input: string) => {
    switch (new URL(input, 'https://local.test').pathname) {
      case '/api/v1/auth/me': return Response.json({ user: { id: 'admin', role: 'admin' } });
      case '/api/v1/domains': return Response.json({ items: domains, pagination: { total: domains.length } });
      case '/api/v1/accounts': return Response.json({ items: accounts });
      case '/api/v1/providers':
      case '/api/v1/objects/categories':
      case '/api/v1/accounts/account-0/domains':
      case '/api/v1/accounts/account-1/domains': return Response.json({ items: [] });
      default: throw new Error('Unexpected mock request ' + input);
    }
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <AuthProvider><MemoryRouter initialEntries={['/domains']}><DomainsPage /></MemoryRouter></AuthProvider>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('编辑时可核对长域名和所属账户的完整后缀', async () => {
  mountDomains();
  fireEvent.click(await screen.findByRole('button', { name: '编辑 ' + domains[1].name }));
  const drawer = within(await screen.findByRole('dialog', { name: '编辑域名' }));
  await waitFor(() => {
    expect(drawer.getByText(domains[1].name)).toBeVisible();
    expect(drawer.getByText(accounts[1].name + ' · ' + accounts[1].provider)).toBeVisible();
  });
  expect(drawer.queryByText(domains[0].name)).toBeNull();
  expect(drawer.queryByRole('textbox', { name: '域名' })).toBeNull();
});

it('添加域名时切换同前缀账户会同步更新完整标识', async () => {
  mountDomains();
  fireEvent.click(await screen.findByRole('button', { name: '添加域名' }));
  const drawer = within(await screen.findByRole('dialog', { name: '添加管理域名' }));
  const account = drawer.getByRole('combobox', { name: 'DNS 平台账户' });
  await within(account).findByText(accounts[1].name, { exact: false });
  const selection = { selector: ':not(option)' };
  for (const item of accounts) {
    fireEvent.change(account, { target: { value: item.id } });
    await waitFor(() => expect(drawer.getByText(item.name + ' · ' + item.provider, selection)).toBeVisible());
  }
  expect(drawer.queryByText(accounts[0].name + ' · ' + accounts[0].provider, selection)).toBeNull();
  expect(drawer.getByRole('textbox', { name: '域名' })).toBeEnabled();
});

it('逐项勾选使表头进入半选状态，再次全选或清空会同步每一行', async () => {
  mountDomains();
  const all = await screen.findByRole('checkbox', { name: '选择当前页全部域名' });
  const rows = domains.map(domain => screen.getByRole('checkbox', { name: '选择域名 ' + domain.name }));
  expect(all).not.toBeChecked();
  expect(all).not.toBePartiallyChecked();
  fireEvent.click(rows[0]);
  expect(all).toBePartiallyChecked();
  expect(rows[1]).not.toBeChecked();
  fireEvent.click(all);
  expect(all).toBeChecked();
  expect(all).not.toBePartiallyChecked();
  for (const row of rows) expect(row).toBeChecked();
  fireEvent.click(all);
  expect(all).not.toBeChecked();
  expect(all).not.toBePartiallyChecked();
  for (const row of rows) expect(row).not.toBeChecked();
  expect(screen.queryByLabelText('批量操作')).toBeNull();
});

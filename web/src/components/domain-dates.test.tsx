import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../lib/api';
import { DomainDate, DomainDates } from './domain-dates';

vi.mock('../lib/api', async original => ({ ...await original<object>(), api: vi.fn() }));
const request = vi.mocked(api);
const dates = { registered_at: '2022-03-04T00:00:00Z', expires_at: '2027-05-05T23:30:00-05:00', expiry_notice_enabled: true };

function showDates(canWrite = true) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  render(<QueryClientProvider client={client}><DomainDates id="src" canWrite={canWrite}/></QueryClientProvider>);
  return client;
}

afterEach(() => {
  cleanup();
  request.mockReset();
});

describe('domain registration dates', () => {
  it('uses the same UTC calendar day for the summary, editor and saved values', async () => {
    request.mockResolvedValueOnce(dates).mockResolvedValueOnce({ ok: true })
      .mockResolvedValueOnce({ ...dates, expires_at: '2028-05-05T00:00:00Z' });
    showDates();
    expect(await screen.findByText('2022-03-04')).toHaveAttribute('datetime', '2022-03-04');
    expect(screen.getByText('2027-05-06')).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: '手动维护日期' }));
    expect(screen.getByLabelText('注册日期')).toHaveValue('2022-03-04');
    const expires = screen.getByLabelText('到期日期');
    expect(expires).toHaveValue('2027-05-06');
    expect(expires).toHaveAttribute('min', '2022-03-04');
    fireEvent.change(expires, { target: { value: '2028-05-05' } });
    fireEvent.click(screen.getByRole('button', { name: '保存日期' }));
    expect(await screen.findByText('2028-05-05')).toBeVisible();
    expect(request).toHaveBeenCalledWith('/domains/src/dates', {
      method: 'PUT', json: { registered_at: '2022-03-04', expires_at: '2028-05-05' },
    });
    expect(screen.queryByLabelText('到期日期')).not.toBeInTheDocument();
  });

  it('clears the notice error after a successful retry and invalidates the domain list', async () => {
    request.mockResolvedValueOnce(dates).mockRejectedValueOnce(new Error('提醒更新失败'))
      .mockResolvedValueOnce({ ok: true }).mockResolvedValueOnce({ ...dates, expiry_notice_enabled: false });
    const client = showDates();
    client.setQueryData(['domains', 'page=1'], { items: [dates] });
    const notice = screen.getByRole('checkbox', { name: '启用此域名的到期提醒' });
    await waitFor(() => expect(notice).toBeChecked());
    fireEvent.click(notice);
    expect(await screen.findByRole('alert')).toHaveTextContent('提醒更新失败');
    expect(notice).toBeChecked();
    fireEvent.click(notice);
    await waitFor(() => expect(notice).not.toBeChecked());
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(client.getQueryState(['domains', 'page=1'])?.isInvalidated).toBe(true);
    expect(request).toHaveBeenNthCalledWith(3, '/domains/src/dates', {
      method: 'PUT', json: { expiry_notice_enabled: false },
    });
  });

  it('keeps missing dates readable and restricts date controls to writers', async () => {
    request.mockResolvedValueOnce({ ...dates, expires_at: null });
    showDates(false);
    await screen.findByText('2022-03-04');
    expect(screen.getByText(/到期日期/)).toHaveTextContent('到期日期 尚未查询');
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
    render(<DomainDate value={null}/>);
    expect(screen.getByText('未查询')).toBeVisible();
  });
});

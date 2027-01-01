import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {cleanup,fireEvent,render,screen,within} from '@testing-library/react';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthProvider} from '../lib/context';
import {DashboardPage} from './dashboard';

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('总览刷新时保留两类指标的完整计数，并按新位数调整显示',async()=>{
  let count=9876543210;
  vi.stubGlobal('fetch',vi.fn(async(url:string)=>{
    if(url==='/api/v1/auth/me')return Response.json({user:{id:'me',role:'admin'}});
    if(url==='/api/v1/dashboard')return Response.json({domains:123456789012,deployments_succeeded:count});
    if(url==='/api/v1/domains'||url==='/api/v1/jobs')return Response.json({items:[]});
    throw new Error('unexpected request');
  }));
  const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
  render(<QueryClientProvider client={client}><AuthProvider><MemoryRouter><DashboardPage/></MemoryRouter></AuthProvider></QueryClientProvider>);

  const link=await screen.findByRole('link',{name:/域名.*123456789012/});
  expect(link).toHaveAttribute('href','/domains');
  expect(within(link).getByText('123456789012').style.getPropertyValue('--digits')).toBe('12');
  const business=within(await screen.findByRole('region',{name:'业务运行概览'}));
  expect(business.getByText('9876543210').style.getPropertyValue('--digits')).toBe('10');

  count=0;
  fireEvent.click(screen.getByRole('button',{name:'刷新'}));
  expect((await business.findByText('0')).style.getPropertyValue('--digits')).toBe('1');
});

import {cleanup,fireEvent,render,screen,waitFor} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {AuditLogPage} from './audit';

const detail={source:'admin',diff:{old:'a',new:'new-owner',hostname:'example.test'}};
function openAudit(){
  const requests:URLSearchParams[]=[];
  const domains=['east','west'].map(id=>({id,name:'example.test',provider:'cloudflare',account_id:id}));
  vi.stubGlobal('fetch',async (path:string)=>{
    const {pathname,searchParams}=new URL(path,'https://local.test');
    if(pathname==='/api/v1/domains')return Response.json({items:domains});
    if(pathname!=='/api/v1/audit')throw new Error('Unexpected request '+pathname);
    requests.push(searchParams);
    const id=searchParams.get('page');
    const event={id,action:'dns.record.update',resource_type:'domain',resource_id:'example.test',
      request_id:'request-'+id,actor_id:'admin',created_at:'2026-12-05T12:00:00Z',detail};
    return Response.json({items:[event],pagination:{total:51}});
  });
  const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
  render(<QueryClientProvider client={client}>
    <MemoryRouter initialEntries={['/audit']}><AuditLogPage/></MemoryRouter>
  </QueryClientProvider>);
  return requests;
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('审计日期区分起止并以 UTC 查询，翻页保留同名域名的准确选择与日期',async()=>{
  const requests=openAudit();
  await screen.findByText('request-1');
  expect(screen.getByText(/日期按 UTC 筛选/)).toBeVisible();
  const start=screen.getByLabelText('开始日期');
  const end=screen.getByLabelText('结束日期');
  expect(start).toHaveAttribute('type','date');
  expect(end).toHaveAttribute('type','date');
  expect(await screen.findByRole('option',{name:/example\.test.*east/})).toHaveValue('east');
  expect(screen.getByRole('option',{name:/example\.test.*west/})).toHaveValue('west');
  fireEvent.change(screen.getByRole('combobox',{name:'审计域名筛选'}),{target:{value:'west'}});
  fireEvent.change(start,{target:{value:'2026-12-01'}});
  fireEvent.change(end,{target:{value:'2026-12-08'}});
  const range={domain_id:'west',from:'2026-12-01T00:00:00Z',to:'2026-12-08T23:59:59Z'};
  await waitFor(()=>expect(Object.fromEntries(requests.at(-1)!)).toMatchObject({...range,page:'1'}));
  await screen.findByText('request-1');
  const results=screen.getByRole('region',{name:'审计事件列表'});
  fireEvent.click(screen.getByRole('button',{name:'下一页'}));
  await screen.findByText('request-2');
  expect(Object.fromEntries(requests.at(-1)!)).toMatchObject({...range,page:'2'});
  expect(screen.getByRole('region',{name:'审计事件列表'})).toBe(results);
  expect(results).toHaveAttribute('tabindex','-1');
});

it('可按请求编号展开审计事件并聚焦保留缩进的 JSON 详情',async()=>{
  openAudit();
  const summary=await screen.findByLabelText('查看 dns.record.update 详情，编号 request-1');
  fireEvent.click(summary);
  const log=screen.getByRole('region',{name:'审计详情 request-1'});
  expect(log).toBeVisible();
  expect(log.textContent).toBe(JSON.stringify(detail,null,2));
  expect(log).toHaveAttribute('tabindex','0');
  log.focus();
  expect(log).toHaveFocus();
  fireEvent.click(summary);
  expect(log).not.toBeVisible();
});

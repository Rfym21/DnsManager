import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {act,cleanup,fireEvent,render,screen,within} from '@testing-library/react';
import {createMemoryRouter,RouterProvider} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {CloudflarePage} from './cloudflare';

const name = 'regional-service-production-backup-edge.cdn.example.test';
const accounts = ['east','west'].map(id=>({id,provider:'cloudflare',name:'生产账户'}));
const domains = accounts.map(({id})=>({id:'zone-'+id,name,account_id:id,provider:'cloudflare'}));
const txt = 'alpha  beta\ngamma';

function mount(search:string) {
  vi.stubGlobal('fetch',vi.fn(async(input:string)=>{
    if (input==='/api/v1/accounts') return Response.json({items:accounts});
    if (input==='/api/v1/domains'||input.endsWith('/hostnames/txt-targets')) return Response.json({items:domains});
    if (input.endsWith('/tunnels')) return Response.json({items:[{id:'t1',name:'edge'}]});
    if (input.endsWith('/hostnames')) return Response.json({items:[
      {id:'h1',hostname:'service.example.test',ssl:{validation_records:[{txt_name:'_dcv.example.test',txt_value:txt}]}},
    ]});
    throw new Error('Unexpected request: '+input);
  }));
  const client = new QueryClient({defaultOptions:{queries:{retry:false}}});
  const router = createMemoryRouter([{path:'/cloudflare',element:<CloudflarePage/>}],{initialEntries:['/cloudflare'+search]});
  render(<QueryClientProvider client={client}><RouterProvider router={router}/></QueryClientProvider>);
  return router;
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('直达和返回时，当前功能跟随路由，重名账户仍可区分',async()=>{
  const router = mount('?tab=tunnels&account_id=east');
  const tabs = within(screen.getByRole('group',{name:'Cloudflare 功能'}));
  expect(tabs.getByRole('button',{current:'page'})).toHaveTextContent('Tunnels');
  const account = screen.getByRole('combobox',{name:'Cloudflare 账户'});
  await within(account).findByRole('option',{name:/生产账户.*west/});
  expect(account).toHaveDisplayValue(/生产账户.*east/);
  fireEvent.change(account,{target:{value:'west'}});
  expect(account).toHaveDisplayValue(/生产账户.*west/);
  fireEvent.click(tabs.getByRole('button',{name:'Custom Hostnames'}));
  expect(tabs.getByRole('button',{current:'page'})).toHaveTextContent('Custom Hostnames');
  await act(async()=>{await router.navigate(-1);});
  expect(tabs.getByRole('button',{current:'page'})).toHaveTextContent('Tunnels');
  expect(screen.getByRole('combobox',{name:'Cloudflare 账户'})).toHaveValue('west');
});

it('TXT 验证目标显示同名域名所属平台和账户，省去无效的状态和操作列',async()=>{
  mount('?tab=hostnames%2Ftxt-targets&domain_id=zone-east');
  const table = within(await screen.findByRole('table'));
  expect(table.getAllByRole('columnheader').map(h=>h.textContent)).toEqual(['域名','平台','平台账户']);
  expect(await table.findByRole('cell',{name:/生产账户.*west/})).toBeVisible();
  expect(table.getByRole('cell',{name:/生产账户.*east/})).toBeVisible();
  expect(table.getAllByRole('cell',{name})).toHaveLength(2);
  expect(table.queryByRole('button')).toBeNull();
  const domain = screen.getByRole('combobox',{name:'Cloudflare 域名'});
  expect(domain).toHaveDisplayValue(/cloudflare.*east/);
  fireEvent.change(domain,{target:{value:'zone-west'}});
  expect(domain).toHaveDisplayValue(/cloudflare.*west/);
});

it('自定义主机保留 TXT 原文，写入目标可区分同平台同名域名',async()=>{
  mount('?domain_id=zone-east');
  const copy = await screen.findByRole('button',{name:'复制'});
  expect(copy.closest('td')?.querySelector('.record-value')?.textContent).toBe(txt);
  fireEvent.click(screen.getByRole('button',{name:'写入TXT验证'}));
  const target = await screen.findByRole('combobox',{name:'写入验证记录的管理域名'});
  await within(target).findByRole('option',{name:/cloudflare.*west/});
  fireEvent.change(target,{target:{value:'zone-west'}});
  expect(target).toHaveDisplayValue(/cloudflare.*west/);
  expect(target).toHaveValue('zone-west');
});

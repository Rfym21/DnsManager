import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {act,cleanup,fireEvent,render,screen,waitFor} from '@testing-library/react';
import {afterEach,expect,it,vi} from 'vitest';
import {api} from '../lib/api';
import {ImportZones} from './import-zones';

vi.mock('../lib/api',async original=>({...await original<object>(),api:vi.fn()}));
const request=vi.mocked(api);
const accounts=['east','west'].map(id=>({id,name:'production-account-'.repeat(4),provider:'cloudflare',remark:'',created_at:'',status:'active'}));
const zones=[{id:'a',name:'first.example.test'},{id:'b',name:'w'.repeat(60)+'.example.test'}];
const firstPage={items:zones,pagination:{total:51}};
const mixed={failed:1,succeeded:1,items:[{id:zones[0].name,status:201,result:{}},{id:zones[1].name,status:409,result:{message:'域名已存在'}}]};

afterEach(()=>{cleanup();request.mockReset();});

async function open(){
  const client=new QueryClient({defaultOptions:{queries:{retry:false},mutations:{retry:false}}});
  request.mockResolvedValueOnce(firstPage);
  render(<QueryClientProvider client={client}><ImportZones open accounts={accounts} onClose={vi.fn()}/></QueryClientProvider>);
  fireEvent.change(screen.getByRole('combobox',{name:'平台账户'}),{target:{value:'east'}});
  await screen.findByRole('checkbox',{name:zones[0].name});
  return client;
}

it('在导入按钮位置显示统计并可定位长域名失败项，翻页清空结果',async()=>{
  await open();
  expect(document.querySelector('.field-selection')).toHaveTextContent(accounts[0].name+' · cloudflare · 账户 east');
  fireEvent.click(screen.getByRole('checkbox',{name:zones[0].name}));
  expect(screen.getByRole('checkbox',{name:'选择本页全部域名'})).toBePartiallyChecked();
  fireEvent.click(screen.getByRole('checkbox',{name:zones[1].name}));
  request.mockResolvedValueOnce(mixed);
  fireEvent.click(screen.getByRole('button',{name:'导入已选 2 项'}));
  const summary=await screen.findByText('成功 1 · 失败 1');
  expect(summary.closest('.drawer-footer')).toBeInTheDocument();
  expect(summary).toHaveFocus();
  expect(request).toHaveBeenLastCalledWith('/domain-batches',{method:'POST',json:{operation:'import',domains:zones.map(z=>({account_id:'east',provider_domain_id:z.id,name:z.name}))}});
  expect(screen.getByRole('checkbox',{name:zones[0].name})).not.toBeChecked();
  fireEvent.click(screen.getByRole('button',{name:'查看失败项'}));
  const failure=screen.getByText(zones[1].name+' · 域名已存在');
  expect(failure).toHaveFocus();
  expect(failure).toHaveClass('record-value');
  const drawer=failure.closest<HTMLElement>('.drawer-body')!;
  drawer.scrollTop=1200;
  request.mockResolvedValueOnce({items:[{id:'c',name:'other.test'}],pagination:{total:51}});
  fireEvent.click(screen.getByRole('button',{name:'下一页'}));
  expect(await screen.findByRole('checkbox',{name:'other.test'})).not.toBeChecked();
  expect(drawer.scrollTop).toBe(0);
  expect(drawer).toHaveFocus();
  expect(summary).not.toBeInTheDocument();
  expect(failure).not.toBeInTheDocument();
  expect(screen.getByRole('button',{name:'导入已选 0 项'})).toBeDisabled();
});

it('切换账户后迟到的导入回执不会覆盖新账户选择',async()=>{
  const client=await open();
  let finish!:(value:typeof mixed)=>void;
  const pending=new Promise<typeof mixed>(resolve=>{finish=resolve;});
  request.mockReturnValueOnce(pending).mockResolvedValueOnce(firstPage);
  fireEvent.click(screen.getByRole('checkbox',{name:'选择本页全部域名'}));
  fireEvent.click(screen.getByRole('button',{name:'导入已选 2 项'}));
  await waitFor(()=>expect(request).toHaveBeenCalledTimes(2));
  fireEvent.change(screen.getByRole('combobox',{name:'平台账户'}),{target:{value:'west'}});
  fireEvent.click(await screen.findByRole('checkbox',{name:zones[0].name}));
  await act(async()=>{finish(mixed);await pending;});
  await waitFor(()=>expect(client.isMutating()).toBe(0));
  expect(document.querySelector('.field-selection')).toHaveTextContent(accounts[1].name+' · cloudflare · 账户 west');
  expect(screen.queryByText('成功 1 · 失败 1')).not.toBeInTheDocument();
  expect(screen.getByRole('checkbox',{name:zones[0].name})).toBeChecked();
  expect(screen.getByRole('button',{name:'导入已选 1 项'})).toBeEnabled();
});

it('搜索新范围后移除上一批的错误和明细',async()=>{
  await open();
  request.mockRejectedValueOnce(new Error('本次导入失败')).mockResolvedValueOnce(firstPage)
    .mockResolvedValueOnce({failed:0,succeeded:1,items:[mixed.items[0]]}).mockResolvedValueOnce({items:[],pagination:{total:0}});
  const search=screen.getByRole('textbox',{name:'搜索平台域名'});
  fireEvent.click(screen.getByRole('checkbox',{name:zones[0].name}));
  fireEvent.click(screen.getByRole('button',{name:'导入已选 1 项'}));
  expect(await screen.findByText('本次导入失败')).toBeVisible();
  fireEvent.change(search,{target:{value:'example'}});
  fireEvent.click(await screen.findByRole('checkbox',{name:zones[0].name}));
  expect(screen.queryByText('本次导入失败')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button',{name:'导入已选 1 项'}));
  fireEvent.click(await screen.findByRole('button',{name:'查看导入明细'}));
  expect(screen.getByText(zones[0].name+' · 已添加')).toHaveFocus();
  fireEvent.change(search,{target:{value:'unmatched'}});
  await waitFor(()=>expect(request).toHaveBeenCalledTimes(5));
  expect(await screen.findByText(/没有匹配的域名/)).toBeVisible();
  expect(screen.queryByText('成功 1 · 失败 0')).not.toBeInTheDocument();
  expect(screen.queryByText('导入明细')).not.toBeInTheDocument();
});

import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {afterEach,expect,it,vi} from 'vitest';
import {AccountsPage} from './accounts';

const prefix='regional-dns-account-'.repeat(3);
const platform='managed-dns-provider-'.repeat(4);
const accounts=['east','west'].map(id=>({id,name:prefix+id,provider:'cloudflare',status:'connected'}));

function showAccounts(items=accounts){
  const requests:string[]=[];
  vi.stubGlobal('fetch',async(path:string,options:RequestInit)=>{
    if(path==='/api/v1/accounts')return Response.json({items});
    if(path==='/api/v1/providers')return Response.json({items:[
      {id:'cloudflare',name:'Cloudflare',category:'dns',fields:[],implemented:true},
      {id:'other',name:platform,category:'dns',fields:[],implemented:false},
    ]});
    requests.push(options.method+' '+path);
    return Response.json({status:'connected'});
  });
  const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
  render(<QueryClientProvider client={client}><AccountsPage/></QueryClientProvider>);
  return requests;
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('同平台重名时列表、操作名称与删除确认显示同一账户标识',async()=>{
  const requests=showAccounts(accounts.map(account=>({...account,name:'华东'})));
  const label='华东 · cloudflare · 账户 west';
  const remove=await screen.findByRole('button',{name:'删除 '+label});
  const row=within(remove.closest('tr')!);
  expect(row.getByText(label)).toBeVisible();
  expect(row.getByRole('button',{name:'编辑 '+label})).toBeEnabled();
  fireEvent.click(remove);
  const dialog=await screen.findByRole('dialog',{name:'删除平台账户'});
  expect(dialog).toHaveTextContent(label);
  expect(dialog).not.toHaveTextContent('east');
  fireEvent.click(within(dialog).getByRole('button',{name:'取消'}));
  expect(requests).toHaveLength(0);
});

it('卡片操作保留完整账户名，验证和取消删除只作用于所选账户',async()=>{
  const requests=showAccounts();
  const name=accounts[1].name;
  const verify=await screen.findByRole('button',{name:'验证 '+name});
  expect(verify).toHaveTextContent('验证');
  expect(screen.getByRole('button',{name:'编辑 '+name})).toHaveTextContent('编辑');
  const remove=screen.getByRole('button',{name:'删除 '+name});
  expect(remove).toHaveTextContent('删除');
  fireEvent.click(verify);
  await waitFor(()=>expect(requests).toEqual(['POST /api/v1/accounts/west/verify']));
  fireEvent.click(remove);
  const dialog=await screen.findByRole('dialog',{name:'删除平台账户'});
  expect(dialog).toHaveTextContent(name);
  fireEvent.click(within(dialog).getByRole('button',{name:'取消'}));
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  expect(requests).toHaveLength(1);
});

it('连接平台时同步显示所选平台全名及适配状态，清空后移除提示',async()=>{
  showAccounts();
  await screen.findAllByText('Cloudflare');
  fireEvent.click(screen.getByRole('button',{name:'连接平台'}));
  const drawer=within(await screen.findByRole('dialog'));
  const select=drawer.getByRole('combobox',{name:'DNS 平台'});
  fireEvent.change(select,{target:{value:'other'}});
  const label=platform+' · 适配待验证';
  expect(drawer.getByText(label,{selector:'span'})).toBeVisible();
  fireEvent.change(select,{target:{value:''}});
  expect(drawer.queryByText(label,{selector:'span'})).not.toBeInTheDocument();
});

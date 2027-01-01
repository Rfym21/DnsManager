import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthProvider} from '../lib/context';
import Topology from './topology';

function openTopology(quick=false){
  const requests:URL[]=[];
  const access={allowed:true};
  const domain={id:'d1',account_id:'account-1',name:'branch.test',provider:'cloudflare'};
  const domains=[domain,{...domain,id:'d2',account_id:'account-2'}];
  const edge={domain_id:'d1',zone:domain.name,account_id:domain.account_id,provider:domain.provider,type:'A',source:'manual',captured_at:'2026-12-25T00:00:00Z',name:'www.branch.test',target:'192.0.2.20',hosts:['web-01'],line:'default',enabled:true,shared:true,cycle:false,proxied:false,wildcard:false};
  vi.stubGlobal('fetch',async (input:string)=>{
    const url=new URL(input,'https://local.test');
    if(url.pathname==='/api/v1/auth/me')return Response.json({user:{id:'viewer',role:'admin'},domain_id:quick?'d1':''});
    requests.push(url);
    if(!access.allowed)return Response.json({message:'权限已收回'},{status:403});
    const reverse=url.searchParams.get('reverse');
    const next=url.searchParams.get('page')==='2';
    const items=reverse?[{...edge,name:next?'alias21.branch.test':'alias.branch.test',type:'CNAME',target:'www.branch.test',hosts:[]}]:next?[{...edge,name:'other.branch.test',proxied:true,hosts:[]}]:[edge];
    return Response.json({items,domains,pagination:{total:21}});
  });
  const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
  render(<QueryClientProvider client={client}><AuthProvider><MemoryRouter initialEntries={['/topology?domainId=d1']}><Topology/></MemoryRouter></AuthProvider></QueryClientProvider>);
  return {requests,access};
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('同名域的筛选回显保留完整账户标识，换账户和重置时清除旧选择',async()=>{
  openTopology();
  const selection={selector:'.field-selection > span'};
  expect(await screen.findByText('branch.test · cloudflare · account-1',selection)).toBeVisible();
  expect(screen.getByText(/cloudflare · account-1 · 本页/)).toBeVisible();
  const domain=screen.getByRole('combobox',{name:'域名'});
  fireEvent.change(domain,{target:{value:'d2'}});
  expect(screen.getByText('branch.test · cloudflare · account-2',selection)).toBeVisible();
  expect(screen.queryByText('branch.test · cloudflare · account-1',selection)).toBeNull();
  fireEvent.change(screen.getByRole('combobox',{name:'账户'}),{target:{value:'account-1'}});
  expect(domain).toHaveValue('');
  expect(screen.queryByText('branch.test · cloudflare · account-2',selection)).toBeNull();
  expect(screen.getByText('cloudflare · account-1',selection)).toBeVisible();
  fireEvent.click(screen.getByRole('button',{name:'重置'}));
  expect(screen.queryByText('cloudflare · account-1',selection)).toBeNull();
});

it('列表和反查分页分别回到各自的结果起点',async()=>{
  openTopology();
  await screen.findByText('www.branch.test');
  fireEvent.click(screen.getByRole('button',{name:'列表'}));
  const results=screen.getByRole('region',{name:'拓扑结果'});
  results.scrollIntoView=vi.fn();
  fireEvent.click(within(results).getByRole('button',{name:'下一页'}));
  expect(await within(results).findByText('other.branch.test')).toBeVisible();
  await waitFor(()=>expect(results).toHaveFocus());
  expect(results.scrollIntoView).toHaveBeenCalled();
  fireEvent.click(within(results).getByRole('button',{name:'反查 192.0.2.20'}));
  const drawer=await screen.findByRole('dialog');
  await within(drawer).findByText('alias.branch.test');
  expect(within(drawer).getByText(/cloudflare · account-1 · default/)).toBeVisible();
  const body=drawer.querySelector<HTMLElement>('.drawer-body')!;
  body.scrollTop=400;
  fireEvent.click(within(drawer).getByRole('button',{name:'下一页'}));
  expect(await within(drawer).findByText('alias21.branch.test')).toBeVisible();
  await waitFor(()=>expect(body).toHaveFocus());
  expect(body.scrollTop).toBe(0);
});

it('按域分段加载，拓扑和列表都能反查并进入授权记录',async()=>{
  const {requests}=openTopology();
  expect(await screen.findByText('共享 IP')).toBeVisible();
  expect(requests[0].searchParams.get('domain_id')).toBe('d1');
  expect(screen.getByText('web-01')).toBeVisible();
  fireEvent.click(screen.getByRole('button',{name:'反查 192.0.2.20'}));
  const drawer=await screen.findByRole('dialog');
  expect(await within(drawer).findByText('alias.branch.test')).toBeVisible();
  expect(requests.at(-1)?.searchParams.get('reverse')).toBe('192.0.2.20');
  expect(within(drawer).getByRole('link',{name:'查看记录'})).toHaveAttribute('href','/domains/d1?search=alias&type=CNAME');
  fireEvent.click(within(drawer).getByRole('button',{name:'关闭面板'}));
  await waitFor(()=>expect(screen.queryByRole('dialog')).toBeNull());
  fireEvent.click(screen.getByRole('button',{name:'列表'}));
  fireEvent.click(screen.getByRole('button',{name:'下一页'}));
  expect(await screen.findByText('other.branch.test')).toBeVisible();
  expect(screen.getByText('代理 · 源站未知')).toBeVisible();
  expect(screen.queryByText('web-01')).toBeNull();
  expect(requests.at(-1)?.searchParams.get('page')).toBe('2');
  fireEvent.change(screen.getByLabelText('IP 地址'),{target:{value:'192.0.2.20'}});
  fireEvent.click(screen.getByRole('button',{name:'查询'}));
  await waitFor(()=>expect(requests.at(-1)?.searchParams.get('ip')).toBe('192.0.2.20'));
  expect(requests.at(-1)?.searchParams.get('page')).toBe('1');
});

it('导出重新鉴权，撤权后移除旧图与下载入口',async()=>{
  const {access,requests}=openTopology();
  await screen.findByText('www.branch.test');
  const save=vi.spyOn(HTMLAnchorElement.prototype,'click');
  access.allowed=false;
  fireEvent.click(screen.getByRole('button',{name:'导出当前页'}));
  expect(await screen.findByText('权限已收回')).toBeVisible();
  expect(requests).toHaveLength(2);
  expect(save).not.toHaveBeenCalled();
  expect(screen.queryByText('www.branch.test')).toBeNull();
  expect(screen.queryByRole('link',{name:'查看记录'})).toBeNull();
});

it('单域会话不请求拓扑',async()=>{
  const {requests}=openTopology(true);
  expect(await screen.findByText('单域登录无法查看拓扑')).toBeVisible();
  expect(requests).toHaveLength(0);
});

it('导出只使用服务端重查的当前页节点，不附加域筛选项',async()=>{
  const {requests}=openTopology();
  await screen.findByText('www.branch.test');
  const save=vi.spyOn(HTMLAnchorElement.prototype,'click').mockImplementation(()=>{});
  const blobs:Blob[]=[];
  const original=globalThis.URL;
  vi.stubGlobal('URL',class extends original{
    static createObjectURL(value:Blob){blobs.push(value);return 'blob:mock';}
    static revokeObjectURL(){}
  });
  fireEvent.click(screen.getByRole('button',{name:'导出当前页'}));
  await waitFor(()=>expect(save).toHaveBeenCalledOnce());
  expect(requests[1].searchParams.get('page')).toBe('1');
  expect(blobs).toHaveLength(1);
  expect(blobs[0].type).toBe('application/json');
  const content=await blobs[0].text();
  expect(JSON.parse(content)).toMatchObject([{name:'www.branch.test'}]);
  expect(content).not.toContain('"domains"');
});

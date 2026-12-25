import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {createMemoryRouter,RouterProvider} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthProvider} from '../lib/context';
import ClusterSyncPage from './cluster-sync';

const root='/api/v1/cluster-sync-policies';
function mount(mode='preview',domain_id=''){
 const requests:{path:string;body?:Record<string,unknown>}[]=[];
 const policy={id:'one',domain_id:'z',name:'测试集群',zone:'example.test',endpoint:'https://api.test',namespace:'apps',suffix:'example.test',last_scan_at:new Date().toISOString(),last_sync_at:'2026-10-04T11:00:00Z',last_sync_plan_id:'last-plan',mode,version:3,scan_id:'read-1'};
 const row={name:'app.example.test',type:'A',uid:'abc',ingress:'web',kind:'create',desired:['192.0.2.1'],current:[],reason:'可提交新增计划'};
 const conflicts={...row,name:'manual.example.test',kind:'conflict',reason:'人工管理的记录'};
 vi.stubGlobal('fetch',async (input:string,init:RequestInit)=>{
  const path=new URL(input,'https://fixture.test').pathname;
  const body=init.body?JSON.parse(String(init.body)):undefined;
  requests.push({path,body});
  if(path==='/api/v1/auth/me')return Response.json({user:{id:'actor',role:'admin'},domain_id,csrf_token:'csrf'});
  if(path==='/api/v1/domains')return Response.json({items:[{id:'z',account_id:'ac',provider:'cloudflare',name:'example.test',ascii_name:'example.test'}]});
  if(path==='/api/v1/accounts')return Response.json({items:[{id:'ac',name:'测试账号'}]});
  if(path===root&&!body)return Response.json({items:mode==='empty'?[]:[policy]});
  if(path===root&&body)return Response.json({policy},{status:201});
  if(path===root+'/one')return Response.json({policy,items:[row,conflicts]});
  if(path===root+'/one/mode'){policy.mode=body.mode;policy.version++;return Response.json({policy});}
  if(path===root+'/one/plan')return Response.json({job_id:'j2',plan_id:'preview'},{status:202});
  throw new Error('Unexpected path '+path);
 });
 const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
 const router=createMemoryRouter([{path:'/cluster-sync',element:<AuthProvider><ClusterSyncPage/></AuthProvider>},{path:'/dns-plans',element:<p>DNS 计划详情</p>}],{initialEntries:['/cluster-sync']});
 render(<QueryClientProvider client={client}><RouterProvider router={router}/></QueryClientProvider>);
 return {requests,client,router};
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('域名会话不查询集群策略',async()=>{
 const {requests}=mount('preview','z');await screen.findByText('需要管理员权限');expect(requests).toHaveLength(1);
});

it('默认只读，筛选冲突，明确确认才启用',async()=>{
 const {requests}=mount();await screen.findByText('manual.example.test');
 expect(screen.getByText('查看已写入的计划')).toHaveAttribute('href','/dns-plans?id=last-plan');
 expect(screen.getByText('查看 example.test 的解析')).toHaveAttribute('href','/domains/z');
 expect(screen.queryByText('生成 DNS 计划')).toBeNull();
 fireEvent.change(screen.getByLabelText('筛选差异'),{target:{value:'conflict'}});
 expect(screen.queryByText('app.example.test')).toBeNull();expect(screen.getByText('人工管理的记录')).toBeVisible();
 fireEvent.click(screen.getByRole('button',{name:'启用受控同步'}));
 expect(requests.filter(x=>x.body)).toHaveLength(0);
 fireEvent.click(within(await screen.findByRole('dialog')).getByText('确认操作'));
 await waitFor(()=>expect(requests.filter(x=>x.body)).toEqual([{path:root+'/one/mode',body:{mode:'enabled',version:3}}]));
});

it('暂停后保留最近确认回执，隐藏扫描和写入动作',async()=>{
 const {requests}=mount('enabled');fireEvent.click(await screen.findByRole('button',{name:'暂停'}));
 const dialog=await screen.findByRole('dialog');expect(dialog.textContent).toContain('保留 DNS 记录和所有权');
 fireEvent.click(within(dialog).getByText('确认操作'));
 await screen.findByText('已暂停');
 expect(screen.queryByText('重新扫描')).toBeNull();expect(screen.queryByText('生成 DNS 计划')).toBeNull();
 expect(screen.getByText('查看已写入的计划')).toHaveAttribute('href','/dns-plans?id=last-plan');
 expect(requests.filter(x=>x.body)).toEqual([{path:root+'/one/mode',body:{mode:'paused',version:3}}]);
});

it('受控策略只向计划页提交扫描编号，不直接写 DNS',async()=>{
 const {requests,router}=mount('enabled');fireEvent.click(await screen.findByText('生成 DNS 计划'));
 await screen.findByText('DNS 计划详情');expect(router.state.location.search).toContain('preview');
 expect(requests.filter(x=>x.body)).toEqual([{path:root+'/one/plan',body:{version:3,scan_id:'read-1'}}]);
});

it('新建策略使用独立只读凭据，凭据不留在查询缓存',async()=>{
 const {requests,client}=mount('empty');fireEvent.click(await screen.findByRole('button',{name:'新建策略'}));
 await screen.findByRole('option',{name:/example.test/});
 for(const [name,value] of Object.entries({'策略名称':'测试集群','API 地址':'https://api.test','命名空间':'apps','托管域名':'z','允许的域名后缀':'example.test','只读令牌':'fixture-token'}))fireEvent.change(screen.getByLabelText(name),{target:{value}});
 fireEvent.click(screen.getByText('保存为手动预览'));
 await waitFor(()=>expect(requests.filter(x=>x.body)).toHaveLength(1));
 expect(requests.find(x=>x.body)?.body).toMatchObject({name:'测试集群',token:'fixture-token',domain_id:'z',suffix:'example.test',namespace:'apps'});
 expect(JSON.stringify(client.getQueryCache().getAll().map(q=>q.state.data))).not.toContain('fixture-token');
 expect(JSON.stringify(client.getMutationCache().getAll().map(q=>q.state.variables))).not.toContain('fixture-token');
});

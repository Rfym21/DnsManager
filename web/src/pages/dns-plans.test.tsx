import {act,cleanup,fireEvent,render,screen,waitFor} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {createMemoryRouter,RouterProvider} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthProvider} from '../lib/context';
import {groupKinds,kinds,type Plan,type PlanGroup} from '../lib/dns-plans';
import {JobsPage} from './jobs';
import DNSPlansPage from './dns-plans';

const created_at='2026-12-02T09:30:01Z';
const zone='example.test';
const domains=['src','dst','other','duplicate'].map((id,i)=>({
 id,provider:i===1?'dnspod':'cloudflare',account_id:'account-'+id,provider_domain_id:i===3?'src':id,
 name:i===2?'other.test':zone,ascii_name:i===2?'other.test':i===0?'EXAMPLE.TEST.':zone,permissions:['dns:read','dns:write'],
}));
const record={type:'A',name:'www',ttl:300,enabled:true,proxied:false,value:'192.0.2.1'};
const addition:PlanGroup={name:'www.example.test',key:'new',type:'A',kind:'add',action:'create',source:[record],line:'default'};
const groups:PlanGroup[]=[
 addition,{...addition,key:'txt',name:'text.example.test',type:'TXT',source:[{...record,type:'TXT',value:'private-value'}]},
 {...addition,key:'match',name:'match.example.test',kind:'same',action:'skip',target:[record]},
 {...addition,key:'change',name:'change.example.test',kind:'conflict',action:'update',target:[{...record,value:'192.0.2.2'}],reasons:['记录值不一致']},
 {...addition,key:'unsupported',name:'blocked.example.test',kind:'unsupported',action:'skip',reasons:['线路不可映射']},
 {...addition,key:'unique',name:'unique.example.test',kind:'target_only',source:[],target:[record],action:'skip'},
];
function makePlan(items=groups):Plan{
 return {id:'p1',mode:'compare',zone,status:'ready',source_domain_id:'src',target_domain_id:'dst',source_provider:'cloudflare',target_provider:'dnspod',
  version:'version-1',policy_version:'policy-1',created_at,source_time:created_at,target_time:created_at,expires_at:new Date(Date.now()+900000).toISOString(),
  can_apply:false,can_update:false,can_reverse:false,can_retry:false,can_reconcile:false,target_groups:10,job_id:'preview',job_state:'succeeded',
  summary:Object.fromEntries(kinds.map(kind=>[kind,items.filter(item=>item.kind===kind).length]))};
}
class Stream extends EventTarget {
 static instances:Stream[]=[];
 closed=false;
 constructor(){super();Stream.instances.push(this);}
 close(){this.closed=true;}
}
function mount(path='/dns-plans?id=p1',options:{plan?:Partial<Plan>;items?:PlanGroup[];domain?:string;job?:string;admin?:boolean;recent?:Plan[];choices?:typeof domains}={}){
 const items=options.items??groups;
 const choices=options.choices??domains;
 const plan={...makePlan(items),...options.plan};
 const job={id:'apply',kind:'dns_plan_apply',resource_id:'p1',state:options.job??'succeeded',created_at,message:'任务专属信息'};
 const requests:URL[]=[];
 const writes:{route:string;data:Record<string,unknown>;headers:Headers}[]=[];
 const responses:Promise<Response>[]=[];
 const denied=new Set<string>();
 vi.stubGlobal('EventSource',Stream);
 vi.stubGlobal('fetch',async(input:string,init:RequestInit)=>{
  const url=new URL(input,'https://local.test');
  const route=url.pathname.slice('/api/v1'.length);
  requests.push(url);
  if(denied.has(route))return Response.json({code:'forbidden',message:'访问权限已撤销'},{status:403});
  if(init.method==='POST'){
   writes.push({route,data:JSON.parse(String(init.body)),headers:new Headers(init.headers)});
   if(responses.length)return responses.shift();
   if(route==='/dns-plans/p1/reverse')return Response.json({plan_id:'reverse',job_id:'preview2'},{status:202});
   if(route==='/jobs/apply/reconcile')return Response.json({job,items:[]});
   if(route==='/jobs/apply/cancel')return Response.json({ok:true});
   return Response.json({plan_id:'p1',job_id:'apply'},{status:202});
  }
  if(route==='/auth/me')return Response.json({user:{id:'tester',role:options.admin?'admin':'restricted'},domain_id:options.domain,csrf_token:'fixture'});
  if(route==='/domains')return Response.json({items:choices});
  if(route==='/accounts'&&options.admin)return Response.json({items:choices.map(d=>({id:d.account_id,name:'同名账户'}))});
  if(route==='/dns-plans'){
   const recent=options.recent??[];
   const size=Number(url.searchParams.get('page_size'));
   const start=(Number(url.searchParams.get('page'))-1)*size;
   return Response.json({items:recent.slice(start,start+size),pagination:{total:recent.length}});
  }
  if(route==='/dns-plans/p1'||route==='/dns-plans/reverse'){
   const kind=url.searchParams.get('kind');
   const size=Number(url.searchParams.get('page_size'));
   const page=Number(url.searchParams.get('page'));
   const filtered=items.filter(item=>!kind||kind===item.kind);
   return Response.json({plan:route.endsWith('/reverse')?{...plan,id:'reverse',mode:'reverse',status:'collecting',can_reverse:false}:plan,
    items:filtered.slice((page-1)*size,page*size),pagination:{total:filtered.length}});
  }
  if(route==='/jobs/preview')return Response.json({job:{id:'preview',kind:'dns_plan_preview',total:2,completed:1,state:'running',created_at}});
  if(route==='/jobs/apply')return Response.json({job,items:[]});
  if(route==='/jobs/apply/logs')return Response.json({items:[{id:'1',created_at,message:'任务专属日志'}]});
  throw new Error('Unexpected request '+input);
 });
 const router=createMemoryRouter([{path:'/dns-plans',element:<DNSPlansPage/>},{path:'/jobs/:id',element:<JobsPage/>}],{initialEntries:[path]});
 const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
 render(<QueryClientProvider client={client}><AuthProvider><RouterProvider router={router}/></AuthProvider></QueryClientProvider>);
 return {plan,job,writes,requests,responses,denied,router,client};
}
afterEach(()=>{cleanup();vi.useRealTimers();vi.unstubAllGlobals();vi.restoreAllMocks();Stream.instances=[];});

it('单域登录无法从深链读取计划或域名列表',async()=>{
 const {requests}=mount('/dns-plans?plan_id=p1',{domain:'src'});
 await waitFor(()=>expect(requests.length).toBeGreaterThan(0));
 expect(screen.getByText('当前会话无法跨账户对照')).toBeVisible();
 expect(requests.map(item=>item.pathname)).toEqual(['/api/v1/auth/me']);
});

it('只提供另一账户同名且不同区域的目标，换向后立即清除已打开的结果',async()=>{
 const {router,writes}=mount('/dns-plans');
 const source=await screen.findByLabelText('来源账户与域名');
 await screen.findByText('example.test · cloudflare · account-src');
 fireEvent.change(source,{target:{value:'src'}});
 const target=await screen.findByLabelText('目标账户与域名');
 await waitFor(()=>expect([...(target as HTMLSelectElement).options].map(option=>option.value)).toEqual(['','dst']));
 fireEvent.change(target,{target:{value:'dst'}});
 await waitFor(()=>expect(screen.getByText('生成对照预览')).toBeEnabled());
 expect(screen.getByText('example.test · cloudflare · account-src',{selector:'.field-selection > span'})).toBeVisible();
 expect(screen.getByText('example.test · dnspod · account-dst',{selector:'.field-selection > span'})).toBeVisible();
 fireEvent.click(await screen.findByRole('button',{name:'生成对照预览'}));
 await screen.findByText('www.example.test · A');
 expect(writes.map(({route,data})=>({route,data}))).toEqual([{route:'/dns-plans',data:{source_domain_id:'src',target_domain_id:'dst'}}]);
 fireEvent.click(await screen.findByLabelText('交换来源和目标'));
 await waitFor(()=>expect(router.state.location.search).toBe('?source_domain_id=dst&target_domain_id=src'));
 expect(screen.queryByText('www.example.test · A')).toBeNull();
 await waitFor(()=>expect(screen.getByLabelText('目标账户与域名')).toHaveValue('src'));
 expect(screen.getByLabelText('目标账户与域名').closest('label')?.querySelector('.field-selection')).toHaveTextContent('account-src');
});

it('同一平台的同名账户仅末位不同，确认抽屉再次显示实际写入账户',async()=>{
 const choices=domains.slice(0,2).map((domain,index)=>({...domain,provider:'cloudflare',account_id:'same-account-'+index}));
 const {writes}=mount(undefined,{admin:true,choices,plan:{can_apply:true,target_provider:'cloudflare'}});
 expect(await screen.findByText('example.test · cloudflare · 同名账户 · same-account-1',{selector:'.field-selection > span'})).toBeVisible();
 expect(screen.getByText('example.test · cloudflare · 同名账户 · same-account-0',{selector:'.field-selection > span'})).toBeVisible();
 fireEvent.click(screen.getByLabelText('选择新增 www.example.test A'));
 fireEvent.click(screen.getByText('核对写入范围'));
 expect(await screen.findByRole('dialog')).toHaveTextContent('目标账户 同名账户 · same-account-1');
 expect(writes).toHaveLength(0);
});

it('切换最近计划页码后，焦点保留在列表标题',async()=>{
 const recent=Array.from({length:21},(_,i)=>({...makePlan(),id:'plan'+i,zone:'host'+i+'.example.test'}));
 const {requests}=mount('/dns-plans',{recent});
 const title=await screen.findByRole('heading',{name:'最近计划'});
 title.scrollIntoView=vi.fn();
 fireEvent.click(await screen.findByLabelText('下一页'));
 expect(await screen.findByRole('link',{name:'host20.example.test · 跨云对照'})).toBeVisible();
 expect(title).toHaveFocus();
 fireEvent.click(screen.getByLabelText('上一页'));
 expect(await screen.findByRole('link',{name:'host0.example.test · 跨云对照'})).toBeVisible();
 expect(title).toHaveFocus();
 expect(title.scrollIntoView).toHaveBeenCalledTimes(2);
 expect(requests.some(url=>url.pathname==='/api/v1/accounts')).toBe(false);
});

it('两端快照只读，键盘可聚焦展开全部五类，摘要不导出域名、标识、记录内容或错误',async()=>{
 const {writes,requests}=mount('/dns-plans?plan_id=p1',{plan:{blocked_reason:'private-error'}});
 const expand=await screen.findByRole('button',{name:'www.example.test · A'});
 expand.focus();expect(expand).toHaveFocus();fireEvent.click(expand);
 expect(expand).toHaveAttribute('aria-expanded','true');expect(screen.getByText('192.0.2.1')).toBeVisible();
 fireEvent.click(screen.getByRole('button',{name:'text.example.test · TXT'}));
 expect(screen.getByText('TXT 内容已隐藏')).toBeVisible();
 expect(screen.queryByText('private-value')).toBeNull();
 expect(screen.queryByRole('checkbox')).toBeNull();expect(screen.queryByText('核对写入范围')).toBeNull();
 for(const kind of kinds){
  const filtered=groups.filter(group=>group.kind===kind);
  fireEvent.click(screen.getByRole('button',{name:groupKinds[kind]+' '+filtered.length}));
  await waitFor(()=>expect(screen.getAllByRole('article')).toHaveLength(filtered.length));
  expect(requests.at(-1)?.searchParams.get('kind')).toBe(kind);
  expect(await screen.findByText(filtered[0].name+' · '+filtered[0].type)).toBeVisible();
 }
 const create=vi.spyOn(URL,'createObjectURL').mockReturnValue('blob:test');
 vi.spyOn(HTMLAnchorElement.prototype,'click').mockImplementation(()=>{});
 fireEvent.click(screen.getByText('导出脱敏摘要'));
 const raw=await (create.mock.calls[0][0] as Blob).text();
 expect(JSON.parse(raw).groups).toEqual(makePlan().summary);
 expect(raw).not.toMatch(/example|private|192[.]0|version|account|src|dst/);
 expect(writes).toHaveLength(0);
});

it('10001 组可分页读取，选择仅限本页新增，跨页保留并可清空',async()=>{
 const items=Array.from({length:10001},(_,i)=>({...addition,key:'k'+i,name:'host'+i+'.example.test'}));
 const {requests}=mount(undefined,{plan:{can_apply:true},items});
 fireEvent.click(await screen.findByText('选择本页新增'));
 expect(screen.getByText('跨页已选 50 组')).toBeVisible();
 fireEvent.click(screen.getByLabelText('下一页'));
 await screen.findByText('host50.example.test · A');
 expect(requests.at(-1)?.searchParams.get('page')).toBe('2');
 expect(screen.getByText('共 10001 条')).toBeVisible();
 expect(screen.getByText('跨页已选 50 组')).toBeVisible();
 fireEvent.click(screen.getByText('清空选择'));
 expect(screen.getByText('核对写入范围')).toBeDisabled();
});

it('新增开关不允许更新，丢回执后重试复用幂等键，双击不会重复提交',async()=>{
 const {writes,responses,router}=mount(undefined,{plan:{can_apply:true}});
 fireEvent.click(await screen.findByLabelText('选择新增 www.example.test A'));
 expect(screen.queryByLabelText(/选择更新/)).toBeNull();
 fireEvent.click(screen.getByText('核对写入范围'));
 expect(await screen.findByText('提交 1 组')).toBeDisabled();
 fireEvent.click(screen.getByLabelText(/我已核对目标/));
 responses.push(Promise.resolve(Response.json({code:'offline',message:'回执中断'},{status:503})));
 const submit=screen.getByText('提交 1 组');
 act(()=>{submit.click();submit.click();});
 await screen.findByText('回执中断');
 expect(writes).toHaveLength(1);
 fireEvent.click(submit);
 await waitFor(()=>expect(router.state.location.pathname).toBe('/jobs/apply'));
 expect(writes.map(w=>w.route)).toEqual(['/dns-plans/p1/apply','/dns-plans/p1/apply']);
 expect(writes[0].headers.get('X-CSRF-Token')).toBe('fixture');
 expect(writes[0].data).toEqual({version:'version-1',keys:['new'],confirm:true,confirm_risk:false,idempotency_key:expect.any(String)});
 expect(writes[1].data).toEqual(writes[0].data);
});

it('显式更新需再次核对，普通对照永不允许删除目标独有记录',async()=>{
 const items=groups.map(item=>item.kind==='target_only'?{...item,action:'delete' as const}:item);
 const {writes}=mount(undefined,{plan:{can_apply:true,can_update:true},items});
 fireEvent.click(await screen.findByLabelText('选择更新 change.example.test A'));
 expect(screen.queryByLabelText(/选择删除/)).toBeNull();
 fireEvent.click(screen.getByText('核对写入范围'));
 fireEvent.click(await screen.findByLabelText(/我已核对目标/));
 expect(screen.getByText('提交 1 组')).toBeDisabled();
 expect(screen.getByText(/更新占 10.0%/)).toBeVisible();
 fireEvent.click(screen.getByLabelText(/我确认更新 1 组、删除 0 组/));
 fireEvent.click(screen.getByText('提交 1 组'));
 await waitFor(()=>expect(writes[0]?.data).toMatchObject({keys:['change'],confirm_risk:true}));
});

it('反向计划只删除有回执允许的组，必须独立确认',async()=>{
 const items=groups.map(item=>item.kind==='target_only'?{...item,action:'delete' as const}:item);
 const {writes}=mount(undefined,{plan:{mode:'reverse',parent_id:'p0',can_apply:true,can_update:true},items});
 fireEvent.click(await screen.findByLabelText('选择删除 unique.example.test A'));
 fireEvent.click(screen.getByText('核对写入范围'));
 fireEvent.click(await screen.findByLabelText(/我已核对目标/));
 expect(screen.getByText('提交 1 组')).toBeDisabled();
 expect(writes).toHaveLength(0);
 fireEvent.click(screen.getByLabelText(/我确认更新 0 组、删除 1 组/));
 fireEvent.click(screen.getByText('提交 1 组'));
 await waitFor(()=>expect(writes[0]?.data).toMatchObject({keys:['unique'],confirm_risk:true}));
});

it('预览已过期时不显示写入控件，仍可查看快照',async()=>{
 const {writes}=mount(undefined,{plan:{can_apply:true,expires_at:created_at}});
 await screen.findByText(/预览已过期/);
 expect(screen.queryByText('核对写入范围')).toBeNull();
 expect(screen.getByText('www.example.test · A')).toBeVisible();
 expect(writes).toHaveLength(0);
});

it('采集状态轮询过渡到结果，读权限撤销时擦除详情并停止后续轮询',async()=>{
 vi.useFakeTimers({toFake:['setInterval','clearInterval']});
 const {plan,denied,requests}=mount(undefined,{plan:{status:'collecting',job_state:'running'}});
 await screen.findByText('正在采集并比对快照');
 expect(screen.getByRole('progressbar',{name:'已采集快照'})).toHaveAttribute('aria-valuenow','1');
 expect(screen.queryByText('www.example.test · A')).toBeNull();
 plan.status='ready';plan.job_state='succeeded';
 await act(async()=>{await vi.advanceTimersByTimeAsync(2500);});
 await screen.findByText('www.example.test · A');
 denied.add('/dns-plans/p1');
 await act(async()=>{await vi.advanceTimersByTimeAsync(30000);});
 await screen.findByText('访问权限已撤销');
 expect(screen.queryByText('www.example.test · A')).toBeNull();
 const count=requests.length;
 await act(async()=>{await vi.advanceTimersByTimeAsync(60000);});
 expect(requests).toHaveLength(count);
});

it.each(['/jobs/apply','/jobs/apply/logs'])('任务或日志撤权后立即关闭事件流并移除缓存 %s',async route=>{
 vi.useFakeTimers({toFake:['setInterval','clearInterval']});
 const {denied,requests,client}=mount('/jobs/apply',{job:'running'});
 await screen.findByText(/任务专属日志/);
 await waitFor(()=>expect(Stream.instances).toHaveLength(1));
 const stream=Stream.instances[0];
 expect(stream.closed).toBe(false);
 denied.add(route);
 await act(async()=>{
  if(route.endsWith('/logs'))fireEvent.click(screen.getByText('刷新'));
  else stream.dispatchEvent(new Event('error'));
 });
 expect(screen.getByText('访问权限已撤销')).toBeVisible();
 expect(stream.closed).toBe(true);
 expect(screen.queryByText(/任务专属/)).toBeNull();
 expect(client.getQueryData(['job-logs','apply'])).toBeUndefined();
 expect(client.getQueryData(['jobs','apply'])).toBeUndefined();
 const count=requests.length;
 await act(async()=>{await vi.advanceTimersByTimeAsync(30000);});
 expect(requests).toHaveLength(count);
 expect(Stream.instances).toHaveLength(1);
});

it('未知结果只能核对，核对后仅服务端允许时显示重试',async()=>{
 const {plan,job,writes}=mount('/jobs/apply',{job:'unknown',plan:{status:'claimed',apply_job_id:'apply',can_reconcile:true}});
 const reconcile=await screen.findByText('核对平台结果');
 expect(screen.queryByText('继续未完成项')).toBeNull();
 plan.can_retry=true;plan.can_reconcile=false;job.state='failed';
 fireEvent.click(reconcile);
 expect(await screen.findByText('继续未完成项')).toBeEnabled();
 expect(screen.queryByText('核对平台结果')).toBeNull();
 expect(writes.map(w=>w.route)).toEqual(['/jobs/apply/reconcile']);
});

it('写入任务可请求取消，取消不会提交恢复或重试',async()=>{
 const {writes}=mount('/jobs/apply',{job:'running'});
 fireEvent.click(await screen.findByText('请求取消'));
 await waitFor(()=>expect(writes.map(w=>w.route)).toEqual(['/jobs/apply/cancel']));
 expect(screen.getByText(/取消仅停止未发送/)).toBeVisible();
});

it('任务详情恢复入口只生成预览并进入新计划',async()=>{
 const {router,writes}=mount('/jobs/apply',{plan:{status:'claimed',apply_job_id:'apply',can_reverse:true}});
 fireEvent.click(await screen.findByText('生成恢复预览'));
 await screen.findByText('反向恢复 · example.test');
 expect(router.state.location.search).toBe('?id=reverse');
 expect(writes.map(w=>w.route)).toEqual(['/dns-plans/p1/reverse']);
});

it('高风险批次返回原因与明细，确认后仅补充确认凭据并复用幂等键',async()=>{
 const {responses,writes}=mount(undefined,{plan:{can_apply:true,can_update:true}});
 fireEvent.click(await screen.findByLabelText('选择更新 change.example.test A'));
 fireEvent.click(screen.getByText('核对写入范围'));
 fireEvent.click(await screen.findByLabelText(/我已核对目标/));
 fireEvent.click(screen.getByLabelText(/我确认更新/));
 responses.push(Promise.resolve(Response.json({code:'batch_risk_confirmation_required',message:'需要确认',batch_risk:{
  confirmation:'review-key',expires_at:new Date(Date.now()+120000).toISOString(),domains:[{domain_id:'dst',domain:zone,reasons:['累计更新比例超过阈值'],
   groups:[{name:'change',type:'A',line:'default',operation:'update'}]}],
 }},{status:422})));
 fireEvent.click(screen.getByText('提交 1 组'));
 expect(await screen.findByText('累计更新比例超过阈值')).toBeVisible();
 expect(writes).toHaveLength(1);
 expect(screen.getByText('确认高风险变更')).toBeDisabled();
 fireEvent.click(screen.getByLabelText('我已核对受影响的记录组和风险'));
 fireEvent.click(screen.getByText('确认高风险变更'));
 await waitFor(()=>expect(writes).toHaveLength(2));
 expect(writes[1].data).toEqual({...writes[0].data,risk_confirmation:'review-key'});
});

it('对照提交后换向，迟到的旧计划不会覆盖当前选择',async()=>{
 const {router,responses,writes}=mount('/dns-plans?source_domain_id=src&target_domain_id=dst');
 let release!:(value:Response)=>void;
 responses.push(new Promise(resolve=>{release=resolve;}));
 await waitFor(()=>expect(screen.getByText('生成对照预览')).toBeEnabled());
 fireEvent.click(screen.getByText('生成对照预览'));
 await waitFor(()=>expect(writes).toHaveLength(1));
 fireEvent.click(screen.getByLabelText('交换来源和目标'));
 await waitFor(()=>expect(screen.getByLabelText('目标账户与域名')).toHaveValue('src'));
 await act(async()=>{release(Response.json({plan_id:'p1',job_id:'preview'},{status:202}));});
 expect(screen.queryByText('分组差异')).toBeNull();
 expect(router.state.location.search).toBe('?source_domain_id=dst&target_domain_id=src');
});

it('预览版本变化或关闭开关后，之前的勾选和确认同时失效',async()=>{
 const {plan,client,writes}=mount(undefined,{plan:{can_apply:true}});
 fireEvent.click(await screen.findByLabelText('选择新增 www.example.test A'));
 fireEvent.click(screen.getByText('核对写入范围'));
 fireEvent.click(await screen.findByLabelText(/我已核对目标/));
 plan.version='version-2';
 await act(async()=>{await client.invalidateQueries({queryKey:['dns-plan','p1']});});
 await waitFor(()=>expect(screen.queryByText('提交 1 组')).toBeNull());
 expect(screen.getByText('跨页已选 0 组')).toBeVisible();
 fireEvent.click(screen.getByLabelText('选择新增 www.example.test A'));
 plan.can_apply=false;
 await act(async()=>{await client.invalidateQueries({queryKey:['dns-plan','p1']});});
 await waitFor(()=>expect(screen.queryByText('核对写入范围')).toBeNull());
 expect(writes).toHaveLength(0);
});

it('固定六组样本两次读取结果一致，只有两组新增进入可选范围',async()=>{
 const www={...record,value:'192.0.2.10'};
 const mail={...record,name:'mail',value:'192.0.2.20'};
 const items:PlanGroup[]=[
  {...addition,key:'www',source:[www],target:[www],action:'skip',kind:'same'},
  {...addition,key:'api',name:'api.example.test',type:'AAAA',source:[{...record,type:'AAAA',name:'api',value:'2001:db8::10'}]},
  {...addition,key:'static',name:'static.example.test',type:'CNAME',source:[{...record,type:'CNAME',name:'static',value:'www.example.test.'}]},
  {...addition,key:'mail',name:'mail.example.test',kind:'conflict',action:'update',source:[mail],target:[{...mail,value:'192.0.2.21'}]},
  {...addition,key:'edge',name:'edge.example.test',kind:'unsupported',action:'skip',source:[{...record,name:'edge',value:'192.0.2.30',proxied:true}],reasons:['目标无法保留代理']},
  {...addition,key:'legacy',name:'legacy.example.test',type:'TXT',kind:'target_only',source:[],target:[{...record,name:'legacy',type:'TXT',value:'keep'}],action:'skip'},
 ];
 const {client,writes}=mount(undefined,{plan:{can_apply:true},items});
 await screen.findByText('全部 6');
 for(let i=0;i<2;i++){
  expect(screen.getByText('新增 2')).toBeVisible();
  for(const label of ['冲突','相同','目标独有','不支持'])expect(screen.getByText(label+' 1')).toBeVisible();
  expect(screen.getAllByRole('checkbox').map(input=>input.getAttribute('aria-label'))).toEqual(['选择新增 api.example.test AAAA','选择新增 static.example.test CNAME']);
  if(i===0)await act(async()=>{await client.invalidateQueries({queryKey:['dns-plan','p1']});});
 }
 fireEvent.click(screen.getByRole('button',{name:'edge.example.test · A'}));
 expect(screen.getByText(/已代理/)).toBeVisible();
 expect(screen.getByText(/目标无法保留代理/)).toBeVisible();
 expect(writes).toHaveLength(0);
});

it('从新增筛选页进入确认后，能核对其他分类的必跳过项和未勾选项',async()=>{
 const {writes}=mount(undefined,{plan:{can_apply:true}});
 fireEvent.click(await screen.findByText('新增 2'));
 fireEvent.click(await screen.findByLabelText('选择新增 www.example.test A'));
 fireEvent.click(screen.getByText('核对写入范围'));
 fireEvent.click(await screen.findByText('逐页检查未提交项'));
 expect(await screen.findByText('线路不可映射')).toBeVisible();
 expect(screen.getAllByText('必跳过')).toHaveLength(4);
 expect(screen.getAllByText('未勾选')).toHaveLength(1);
 expect(writes).toHaveLength(0);
});

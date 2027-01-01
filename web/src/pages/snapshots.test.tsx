import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {createMemoryRouter,RouterProvider} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthProvider} from '../lib/context';
import Snapshots from './snapshots';

function setup({admin=true,quick=false,conflict=false,count=3}={}){
  const requests:URL[]=[];
  const posts:{path:string;body:unknown}[]=[];
  const domain={id:'one',account_id:'account1-east',name:'one.test',provider:'cloudflare',permissions:['dns:read']};
  const policy={version:7,enabled:false,notify:false,doh:false,interval_hours:6,retention_days:30,mute_until:'',baseline_id:'s1',last_error:'',next_run_at:''};
  const when='2026-12-24T10:00:00Z';
  const changes={name:'inbox.one.test',type:'MX',line:'default',source:'unknown',public_status:'pending',key:'g'};
  const alert={...changes,id:'alert-1',snapshot_id:'s3',baseline_id:'s1',opened_at:when,status:'open',ignore_until:'',notified:true};
  const items=Array.from({length:count},(_,i)=>count-i).map(n=>({id:'s'+n,generation:n,status:n===2?'incomplete':'complete',source:'manual',created_at:when,completed_at:when,page_count:1,record_count:5,size_bytes:800}));
  vi.stubGlobal('fetch',async (path:string,init:RequestInit)=>{
    const url=new URL(path,'https://local.test');
    const route=url.pathname.replace('/api/v1','');
    if(route==='/auth/me')return Response.json({user:{id:'me',role:admin?'admin':'restricted'},domain_id:quick?'one':''});
    requests.push(url);
    if(init.method==='POST'){
      posts.push({path:route,body:JSON.parse(String(init.body))});
      if(conflict)return Response.json({message:'策略已变化，请刷新后重试',code:'snapshot_changed'},{status:409});
      if(route==='/dns-plans')return Response.json({plan_id:'restore-preview',job_id:'job'},{status:202});
      if(route.endsWith('/snapshots'))return Response.json({job_id:'capture'},{status:202});
      return Response.json({ok:true});
    }
    if(route==='/domains')return Response.json({items:[domain,{...domain,id:'two',account_id:'account1-west'},{...domain,id:'restricted',name:'hidden.test',permissions:['dns:read','dns:restricted']}]});
    if(route==='/domains/one/snapshots'){
      const page=Number(url.searchParams.get('page'));
      return Response.json({items:items.slice((page-1)*20,page*20),policy,alerts:[alert],can_manage:admin,can_restore:admin,latest_id:'s'+count,pagination:{total:count}});
    }
    if(route==='/domains/two/snapshots')return Response.json({items:[],policy:{...policy,baseline_id:''},alerts:[],can_manage:false,can_restore:false,latest_id:'',pagination:{total:0}});
    if(route.endsWith('/diff'))return Response.json({items:[{...changes,change:'modified',before:['10 a.test.'],after:['20 b.test.']}],pagination:{total:1}});
    if(route==='/jobs/capture')return Response.json({job:{id:'capture',state:'succeeded'}});
    throw Error('unexpected request '+route);
  });
  const router=createMemoryRouter([{path:'/snapshots',element:<Snapshots/>},{path:'/dns-plans',element:<h1>恢复计划</h1>}],{initialEntries:['/snapshots?domainId=one']});
  const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
  render(<QueryClientProvider client={client}><AuthProvider><RouterProvider router={router}/></AuthProvider></QueryClientProvider>);
  return {requests,posts,router};
}
afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('同平台同名域在选择后显示完整账户，清空选择时移除标识',async()=>{
  setup();
  const select=await screen.findByRole('combobox',{name:'托管域名'});
  const selection={selector:':not(option)'};
  expect(screen.getByText('one.test · cloudflare · account1-east',selection)).toBeVisible();
  fireEvent.change(select,{target:{value:'two'}});
  expect(await screen.findByText('one.test · cloudflare · account1-west',selection)).toBeVisible();
  expect(screen.queryByText(/account1-east/,selection)).toBeNull();
  fireEvent.change(select,{target:{value:''}});
  await screen.findByText('请选择托管域名');
  expect(screen.queryByText(/account1-/,selection)).toBeNull();
});

it('点击版本号可跨页选择，翻页聚焦时间线并保持两版上限',async()=>{
  setup({count:23});
  const heading=await screen.findByRole('heading',{name:'快照时间线'});
  fireEvent.click(screen.getByText('版本 23'));
  expect(screen.getByRole('checkbox',{name:'选择版本 23'})).toBeChecked();
  fireEvent.click(screen.getByRole('button',{name:'下一页'}));
  await screen.findByText('版本 3');
  expect(heading).toHaveFocus();
  fireEvent.click(screen.getByText('版本 1'));
  expect(screen.getByLabelText('选择版本 3')).toBeDisabled();
  expect(screen.getByText('已选 版本 1、版本 23')).toBeVisible();
  fireEvent.click(screen.getByRole('button',{name:'上一页'}));
  expect(await screen.findByLabelText('选择版本 23')).toBeChecked();
  expect(heading).toHaveFocus();
  expect(screen.getByRole('button',{name:'对比两版'})).toBeEnabled();
});

it('只读用户按版本先后查看配置差异和解析证据，换域立即清除旧结果',async()=>{
  const {requests,posts}=setup({admin:false});
  await screen.findByText('快照时间线');
  expect(screen.queryByRole('option',{name:/hidden.test/})).toBeNull();
  expect(screen.queryByRole('button',{name:/手动采集|恢复预览|设为基线|忽略告警/})).toBeNull();
  expect(screen.queryByLabelText('选择版本 2')).toBeNull();
  fireEvent.click(screen.getByLabelText('选择版本 3'));
  fireEvent.click(screen.getByLabelText('选择版本 1'));
  fireEvent.click(screen.getByRole('button',{name:'对比两版'}));
  const dialog=await screen.findByRole('dialog');
  expect(await within(dialog).findByText('20 b.test.')).toBeVisible();
  expect(within(dialog).getByText('10 a.test.')).toBeVisible();
  expect(within(dialog).getByText('暂未传播')).toBeVisible();
  expect(within(dialog).getByText('来源待确认')).toBeVisible();
  expect(Object.fromEntries(requests.at(-1)!.searchParams)).toMatchObject({from:'s1',to:'s3'});
  fireEvent.click(within(dialog).getByRole('button',{name:'关闭面板'}));
  await waitFor(()=>expect(screen.queryByRole('dialog')).toBeNull());
  fireEvent.change(screen.getByLabelText('托管域名'),{target:{value:'two'}});
  await screen.findByText('还没有快照');
  expect(screen.queryByText('inbox.one.test')).toBeNull();
  expect(posts).toHaveLength(0);
});

it('仅最新完整非空快照可设为基线，保留策略和采集版本，冲突提示刷新',async()=>{
  const {posts}=setup({conflict:true});
  fireEvent.click(await screen.findByRole('button',{name:'设为基线'}));
  expect(screen.getByRole('dialog')).toHaveTextContent('one.test · cloudflare · account1-east');
  expect(posts).toHaveLength(0);
  fireEvent.click(screen.getByRole('button',{name:'确认操作'}));
  await screen.findByText('策略已变化，请刷新后重试');
  expect(posts).toEqual([{path:'/domains/one/baselines',body:{snapshot_id:'s3',generation:3,version:7}}]);
});

it('从指定历史版本只生成恢复预览，跳转计划详情',async()=>{
  const {posts,router}=setup();
  fireEvent.click(await screen.findByRole('button',{name:'从版本 1 生成恢复预览'}));
  expect(screen.getByRole('dialog')).toHaveTextContent('one.test · cloudflare · account1-east');
  fireEvent.click(screen.getByRole('button',{name:'确认操作'}));
  await screen.findByText('恢复计划');
  expect(posts).toEqual([{path:'/dns-plans',body:{mode:'restore',source_snapshot_id:'s1',target_domain_id:'one'}}]);
  expect(router.state.location.search).toBe('?id=restore-preview');
});

it('策略保存仅上传可编辑字段，手动采集跟踪任务终态',async()=>{
  const {posts,requests}=setup();
  fireEvent.click(await screen.findByRole('button',{name:'采集与通知设置'}));
  fireEvent.click(screen.getByLabelText('启用定期采集'));
  fireEvent.change(screen.getByLabelText('采集间隔（小时）'),{target:{value:'12'}});
  fireEvent.click(screen.getByRole('button',{name:'保存设置'}));
  await waitFor(()=>expect(posts[0]).toEqual({path:'/domains/one/snapshots/policy',body:{version:7,enabled:true,interval_hours:12,retention_days:30,notify:false,doh:false,mute_until:''}}));
  await waitFor(()=>expect(screen.queryByRole('dialog')).toBeNull());
  fireEvent.click(await screen.findByRole('button',{name:'手动采集'}));
  await screen.findByText('采集成功');
  expect(posts[1]).toEqual({path:'/domains/one/snapshots',body:{}});
  await waitFor(()=>expect(requests.filter(q=>q.pathname.endsWith('/snapshots'))).toHaveLength(4));
});

it('忽略指定记录组仅发送限时告警规则',async()=>{
  const {posts}=setup();
  fireEvent.click(await screen.findByRole('button',{name:'忽略告警'}));
  fireEvent.click(screen.getByRole('button',{name:'保存忽略规则'}));
  await waitFor(()=>expect(posts).toHaveLength(1));
  expect(posts[0]).toMatchObject({path:'/domains/one/snapshots/ignore',body:{alert_id:'alert-1'}});
  expect(Date.parse((posts[0].body as {until:string}).until)).toBeGreaterThan(Date.now());
});

it('单域登录不发起历史请求',async()=>{
  const {requests}=setup({quick:true});
  expect(await screen.findByText('单域登录无法查看快照')).toBeVisible();
  expect(requests).toHaveLength(0);
});

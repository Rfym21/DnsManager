import {act,cleanup,fireEvent,render,screen,waitFor} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {createMemoryRouter,RouterProvider} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {JobsPage} from './jobs';

class AuditStream extends EventTarget {
  static opened:AuditStream[]=[];
  closed=false;
  constructor(readonly url:string){super();AuditStream.opened.push(this);}
  close(){this.closed=true;}
  emit(type:string,data:unknown){this.dispatchEvent(new MessageEvent(type,{data:JSON.stringify(data)}));}
}
const created_at='2026-11-01T12:00:00Z';
const entry=(id:number|string)=>({id:String(id),level:'info',message:'entry-'+id+'!',created_at});
function openPage(path:string,state='succeeded',history:ReturnType<typeof entry>[]=[]){
  const jobs=Array.from({length:51},(_,i)=>({id:'j'+i,kind:'fixture'+i,state:i===0?state:'succeeded',created_at}));
  const requests:URL[]=[];
  const cursors:(string|null)[]=[];
  const delayed:Promise<Response>[]=[];
  vi.stubGlobal('EventSource',AuditStream);
  vi.stubGlobal('fetch',async (input:string,init:RequestInit)=>{
    const url=new URL(input,'https://local.test');
    requests.push(url);
    if(url.pathname==='/api/v1/jobs'){
      const page=Number(url.searchParams.get('page')||1);
      const size=Number(url.searchParams.get('page_size')||50);
      const filter=url.searchParams.get('state');
      const visible=jobs.filter(job=>!filter||job.state===filter);
      return Response.json({items:visible.slice((page-1)*size,page*size),pagination:{total:visible.length}});
    }
    if(url.pathname==='/api/v1/jobs/j0/retry'&&init.method==='POST'){
      jobs[0].state='queued';
      return Response.json({job:jobs[0]},{status:202});
    }
    const job=jobs.find(job=>url.pathname==='/api/v1/jobs/'+job.id);
    if(job)return Response.json({job,items:[]});
    if(url.pathname.endsWith('/logs')){
      const after=url.searchParams.get('after');
      cursors.push(after);
      if(delayed.length)return delayed.shift();
      const items=history.filter(item=>!after||BigInt(item.id)>BigInt(after)).slice(0,200);
      return Response.json({items});
    }
    throw new Error('Unexpected request: '+url.pathname);
  });
  const router=createMemoryRouter([{path:'/jobs',element:<JobsPage/>},{path:'/jobs/:id',element:<JobsPage/>}],{initialEntries:[path]});
  const client=new QueryClient({defaultOptions:{queries:{retry:false,staleTime:20000}}});
  render(<QueryClientProvider client={client}><RouterProvider router={router}/></QueryClientProvider>);
  return {job:jobs[0],router,cursors,requests,delayed};
}
afterEach(()=>{cleanup();vi.useRealTimers();vi.unstubAllGlobals();AuditStream.opened=[];});

it('任务超过 50 条时能查看剩余记录，详情返回保留页码和筛选，修改筛选时回到首页',async()=>{
  const {router,requests}=openPage('/jobs?domain_id=fixture','failed');
  await screen.findByText('fixture49');
  fireEvent.click(screen.getByRole('button',{name:'下一页'}));
  await screen.findByText('fixture50');
  expect(screen.getByRole('button',{name:'下一页'})).toBeDisabled();
  expect(screen.queryByText('fixture49')).toBeNull();
  expect(Object.fromEntries(requests.at(-1)!.searchParams)).toMatchObject({domain_id:'fixture',page:'2',page_size:'50'});
  fireEvent.click(screen.getByRole('link',{name:'查看详情'}));
  await screen.findByText('j50');
  await act(async()=>{await router.navigate(-1);});
  await screen.findByText('fixture50');
  expect(screen.getByText('第 2 页')).toBeVisible();
  fireEvent.change(screen.getByRole('combobox',{name:'任务状态筛选'}),{target:{value:'failed'}});
  await screen.findByText('fixture0');
  expect(screen.getByText('共 1 条')).toBeVisible();
  expect(screen.getByRole('button',{name:'上一页'})).toBeDisabled();
  expect(Object.fromEntries(requests.at(-1)!.searchParams)).toMatchObject({domain_id:'fixture',page:'1',state:'failed'});
});

it('直接查看终态任务按游标获取完整历史，不打开事件流',async()=>{
  const history=Array.from({length:205},(_,i)=>entry(i+1));
  const {cursors}=openPage('/jobs/j0','succeeded',history);
  const logs=await screen.findByText(/entry-205!/);
  expect(cursors).toEqual([null,'200']);
  expect(logs.textContent?.match(/entry-[0-9]+!/g)).toEqual(history.map(item=>item.message));
  expect(AuditStream.opened).toHaveLength(0);
});

it('合并轮询与实时日志，迟到的响应不会覆盖尾部，终态补齐并去重',async()=>{
  const history=[entry('9007199254740992')];
  const {job,delayed,cursors}=openPage('/jobs/j0','running',history);
  await screen.findByText(/entry-9007199254740992!/);
  const [source]=AuditStream.opened;
  expect(source.url).toBe('/api/v1/jobs/j0/events?after=9007199254740992');
  let release!:(response:Response)=>void;
  delayed.push(new Promise(resolve=>{release=resolve;}));
  fireEvent.click(screen.getByRole('button',{name:'刷新'}));
  await waitFor(()=>expect(cursors).toHaveLength(2));
  const older=entry('9007199254740993');
  const live=entry('9007199254740994');
  const last=entry('9007199254740995');
  act(()=>{source.emit('log',live);source.emit('log',live);});
  await screen.findByText(/entry-9007199254740994!/);
  await act(async()=>{release(Response.json({items:[older]}));});
  const logs=await screen.findByText(/entry-9007199254740993!/);
  expect(logs.textContent?.match(/entry-[0-9]+!/g)).toEqual([history[0].message,older.message,live.message]);
  history.push(older,live,last);
  job.state='succeeded';
  act(()=>source.emit('progress',job));
  expect(source.closed).toBe(true);
  await screen.findByText(/entry-9007199254740995!/);
  expect(cursors.at(-1)).toBe(older.id);
  expect(logs.textContent?.match(/entry-[0-9]+!/g)).toEqual(history.map(item=>item.message));
});

it('任务结束时关闭 EventSource 并停止轮询，重试重新订阅，详情轮询先发现终态时同样补齐日志',async()=>{
  vi.useFakeTimers({toFake:['setInterval','clearInterval']});
  const history=[entry(1)];
  const {job,requests,cursors}=openPage('/jobs/j0','running',history);
  await screen.findByText(/entry-1!/);
  expect(AuditStream.opened).toHaveLength(1);
  const first=AuditStream.opened[0];
  history.push(entry(2));
  job.state='failed';
  act(()=>first.emit('state',job));
  await screen.findByText(/entry-2!/);
  expect(first.closed).toBe(true);
  const count=requests.length;
  await act(async()=>{await vi.advanceTimersByTimeAsync(30000);});
  expect(requests).toHaveLength(count);
  expect(AuditStream.opened).toHaveLength(1);
  fireEvent.click(screen.getByRole('button',{name:'继续未完成项'}));
  fireEvent.click(screen.getByRole('button',{name:'确认操作'}));
  await screen.findByText('排队中');
  expect(AuditStream.opened).toHaveLength(2);
  const second=AuditStream.opened[1];
  expect(second.closed).toBe(false);
  expect(second.url).toBe('/api/v1/jobs/j0/events?after=2');
  job.state='succeeded';
  history.push(entry(3));
  await act(async()=>{await vi.advanceTimersByTimeAsync(10000);});
  await screen.findByText(/entry-3!/);
  await screen.findByText('成功');
  expect(second.closed).toBe(true);
  expect(cursors).toContain('2');
  const finished=requests.length;
  await act(async()=>{await vi.advanceTimersByTimeAsync(30000);});
  expect(requests).toHaveLength(finished);
});

it('切换任务时关闭旧订阅，实时日志不会串到其他详情，返回链接保留筛选和页码',async()=>{
  const {router}=openPage('/jobs/j0?page=2&state=succeeded','running');
  await waitFor(()=>expect(AuditStream.opened).toHaveLength(1));
  const [source]=AuditStream.opened;
  act(()=>source.emit('log',entry(20)));
  await screen.findByText(/entry-20!/);
  await act(async()=>{await router.navigate('/jobs/j50?page=2&state=succeeded');});
  await screen.findByText('j50');
  expect(source.closed).toBe(true);
  expect(screen.queryByText(/entry-20!/)).toBeNull();
  fireEvent.click(screen.getByRole('link',{name:'返回任务中心'}));
  await screen.findByText('第 2 页');
  expect(screen.getByRole('combobox',{name:'任务状态筛选'})).toHaveValue('succeeded');
});

it('在流结束后立刻被重新排队，也会恢复订阅',async()=>{
  const {job}=openPage('/jobs/j0','running');
  await waitFor(()=>expect(AuditStream.opened).toHaveLength(1));
  const [source]=AuditStream.opened;
  job.state='queued';
  act(()=>source.emit('progress',{...job,state:'failed'}));
  await screen.findByText('排队中');
  expect(source.closed).toBe(true);
  await waitFor(()=>expect(AuditStream.opened).toHaveLength(2));
  expect(AuditStream.opened[1].closed).toBe(false);
});

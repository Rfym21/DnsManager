import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {MemoryRouter,Route,Routes} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {JobsPage} from './jobs';

const created_at='2026-12-05T12:00:00Z';
const job={id:'j1',kind:'record_batch',state:'failed',total:3,completed:2,created_at};

function mount(path:string,detail:unknown={job,items:[]}){
 const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
 vi.stubGlobal('fetch',async(input:string)=>{
  const url=new URL(input,'https://local.test');
  if(url.pathname==='/api/v1/jobs'){
   const next=url.searchParams.get('page')==='2';
   return Response.json({items:next?[{...job,id:'j51',name:'批量修改',phase:'写入记录'}]:[job],pagination:{total:51}});
  }
  if(url.pathname==='/api/v1/jobs/j1')return Response.json(detail);
  if(url.pathname==='/api/v1/jobs/j1/logs')return Response.json({items:[{id:'1',level:'info',message:'已读取记录',created_at}]});
  if(url.pathname==='/api/v1/jobs/j1/retry')return Response.json({message:'当前任务已完成'},{status:409});
  throw new Error('Unexpected request '+url.pathname);
 });
 render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[path]}><Routes>
  <Route path="/jobs" element={<JobsPage/>}/><Route path="/jobs/:id" element={<JobsPage/>}/>
 </Routes></MemoryRouter></QueryClientProvider>);
}
afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('没有名称与阶段时展示实际类型和进度，翻页后定位到新任务列表',async()=>{
 mount('/jobs');
 await screen.findByText('record_batch');
 expect(screen.getByText('2 / 3 项')).toBeVisible();
 const list=screen.getByRole('region',{name:'任务列表'});
 const scroll=vi.fn();
 list.scrollIntoView=scroll;
 fireEvent.click(screen.getByRole('button',{name:'下一页'}));
 expect(await screen.findByText('批量修改')).toBeVisible();
 expect(screen.getByText('写入记录')).toBeVisible();
 await waitFor(()=>expect(list).toHaveFocus());
 expect(scroll).toHaveBeenCalled();
});

it.each([
 ['queued','任务执行期间会自动刷新'],
 ['succeeded','可在下方查看执行日志'],
])('无子项时显示 %s 的说明，隐藏空表和无效进度',async(state,description)=>{
 mount('/jobs/j1',{job:{...job,state,total:0,completed:0},items:[]});
 expect(await screen.findByText(/暂无逐项结果/)).toHaveTextContent(description);
 expect(screen.queryByRole('table')).toBeNull();
 expect(screen.queryByRole('progressbar')).toBeNull();
 expect(screen.queryByText('等待任务事件更新')).toBeNull();
});

it('任务输出、逐项详情与执行日志可聚焦，保留进度和完整内容',async()=>{
 const long='abc'.repeat(500);
 mount('/jobs/j1',{job:{...job,result:{value:long}},items:[{index:0,resource_id:'r1',state:'failed',detail:{message:long}}]});
 await screen.findByText(/已读取记录/);
 expect(screen.getByRole('progressbar')).toHaveAttribute('aria-valuenow','2');
 expect(screen.getByRole('progressbar')).toHaveAttribute('aria-valuemax','3');
 fireEvent.click(screen.getByText('查看项目详情'));
 for(const [name,text] of [['任务返回结果',long],['第 1 项详情',long],['执行日志','已读取记录']]){
  const region=screen.getByRole('region',{name});
  expect(region).toHaveTextContent(text);
  expect(region.tabIndex).toBe(0);
  region.focus();
  expect(region).toHaveFocus();
 }
});

it('重试失败只在确认框内提示，关闭后还原页面',async()=>{
 mount('/jobs/j1');
 fireEvent.click(await screen.findByRole('button',{name:'继续未完成项'}));
 const dialog=screen.getByRole('dialog');
 fireEvent.click(within(dialog).getByRole('button',{name:'确认操作'}));
 const alert=await within(dialog).findByRole('alert');
 expect(alert).toHaveTextContent('当前任务已完成');
 expect(alert).toHaveFocus();
 expect(screen.getAllByText('当前任务已完成')).toHaveLength(1);
 fireEvent.click(within(dialog).getByRole('button',{name:'取消'}));
 await waitFor(()=>expect(screen.queryByText('当前任务已完成')).toBeNull());
});

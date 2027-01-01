import {useState} from 'react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {act,cleanup,fireEvent,render,screen,within} from '@testing-library/react';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import type {Plan,PlanGroup} from '../lib/dns-plans';
import {PlanGroups} from './plan-groups';

const plan:Plan={
 id:'p1',mode:'compare',status:'ready',zone:'example.test',source_domain_id:'src',target_domain_id:'dst',
 source_provider:'cloudflare',target_provider:'dnspod',created_at:'2026-12-02T09:30:01Z',version:'v1',policy_version:'v1',
 can_apply:true,can_update:false,can_reverse:false,can_retry:false,can_reconcile:false,
 target_groups:40,summary:{same:40,add:40},
};
const additions:PlanGroup[]=Array.from({length:40},(_,i)=>({
 key:'new'+i,name:'new'+i+'.example.test',type:'A',line:'default',action:'create',kind:'add',
}));

function Additions({pageSize}:{pageSize:number}){
 const[page,setPage]=useState(1);
 return <PlanGroups plan={plan} expired={false} kind="add" items={additions.slice((page-1)*pageSize,page*pageSize)}
  total={additions.length} page={page} pageSize={pageSize} loading={false} onPage={setPage} onKind={vi.fn()} report={vi.fn()}/>;
}

function mount(pageSize=40){
 render(<MemoryRouter><QueryClientProvider client={new QueryClient()}>
  <Additions pageSize={pageSize}/>
 </QueryClientProvider></MemoryRouter>);
}
afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('勾选区域独立于展开按钮，翻页定位到差异列表并保留选择',()=>{
 mount(2);
 const list=screen.getByRole('group',{name:'差异记录组'});
 list.scrollIntoView=vi.fn();
 const checkbox=screen.getByLabelText('选择新增 new0.example.test A');
 fireEvent.click(checkbox.closest('label')!);
 expect(checkbox).toBeChecked();
 expect(screen.getByRole('button',{name:'new0.example.test · A'})).toHaveAttribute('aria-expanded','false');
 fireEvent.click(screen.getByLabelText('下一页'));
 expect(list).toHaveFocus();
 expect(list.scrollIntoView).toHaveBeenCalledTimes(1);
 expect(within(list).getByText('new2.example.test · A')).toBeVisible();
 fireEvent.click(screen.getByLabelText('上一页'));
 expect(screen.getByLabelText('选择新增 new0.example.test A')).toBeChecked();
 expect(list.scrollIntoView).toHaveBeenCalledTimes(2);
});

it('拟写入和未提交项各自定位到本区开头，异步切页保留焦点与确认状态',async()=>{
 const skipped:PlanGroup[]=additions.map((item,i)=>({...item,key:'old'+i,name:'old'+i+'.example.test',kind:'same',action:'skip'}));
 let finish!:()=>void;
 const loading=new Promise<void>(resolve=>{finish=resolve;});
 vi.stubGlobal('fetch',async(input:string)=>{
  const page=Number(new URL(input,'https://local.test').searchParams.get('page'));
  if(page===2)await loading;
  return Response.json({plan,items:skipped.slice((page-1)*20,page*20),pagination:{total:80}});
 });
 mount();
 fireEvent.click(screen.getByText('选择本页新增'));
 fireEvent.click(screen.getByText('核对写入范围'));
 const dialog=within(await screen.findByRole('dialog',{name:'确认写入范围'}));
 const selected=dialog.getByRole('heading',{name:'拟写入组'});
 selected.scrollIntoView=vi.fn();
 fireEvent.click(dialog.getByLabelText('下一页'));
 expect(selected).toHaveFocus();
 expect(selected.scrollIntoView).toHaveBeenCalledTimes(1);
 expect(dialog.getByText('new20.example.test · A')).toBeVisible();
 fireEvent.click(dialog.getByLabelText(/我已核对目标/));
 fireEvent.click(dialog.getByText('逐页检查未提交项'));
 const excluded=dialog.getByRole('group',{name:'未提交项'});
 excluded.scrollIntoView=vi.fn();
 fireEvent.click(await within(excluded).findByLabelText('下一页'));
 expect(excluded).toHaveFocus();
 expect(excluded).toHaveAttribute('aria-busy','true');
 expect(dialog.getByText('提交 40 组')).toBeDisabled();
 await act(async()=>{finish();});
 expect(await within(excluded).findByText('old20.example.test · A · default')).toBeVisible();
 expect(excluded).toHaveFocus();
 expect(excluded.scrollIntoView).toHaveBeenCalledTimes(1);
 expect(selected.scrollIntoView).toHaveBeenCalledTimes(1);
 expect(dialog.getByText('提交 40 组')).toBeEnabled();
});

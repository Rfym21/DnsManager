import {act,cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {afterEach,describe,it,expect,vi} from 'vitest';
import {useState} from 'react';
import {Button,Confirm,Drawer,ErrorState,Field,LoadingBoundary,Pagination} from './ui';
afterEach(()=>{cleanup();vi.useRealTimers();});
describe('LightTide request state machine',()=>{
 it('does not show a delayed skeleton when a request finishes under 150ms',async()=>{vi.useFakeTimers();const rendered=render(<LoadingBoundary pending><button>data</button></LoadingBoundary>);await act(async()=>{vi.advanceTimersByTime(80);});rendered.rerender(<LoadingBoundary pending={false} hasData><button>data</button></LoadingBoundary>);await act(async()=>{vi.advanceTimersByTime(500);});expect(document.querySelector('.light-tide')).toBeNull();expect(screen.getByRole('button',{name:'data'})).toBeVisible();});
 it('keeps previous content interactive for background refresh',()=>{render(<LoadingBoundary pending hasData><button>existing</button></LoadingBoundary>);expect(document.querySelector('.light-tide')).toBeNull();expect(screen.getByRole('button',{name:'existing'}).parentElement).not.toHaveAttribute('inert');});
 it('replaces failed initial request with error and hides stale controls',()=>{render(<LoadingBoundary pending={false} error={new Error('service failed')}><button>hidden</button></LoadingBoundary>);expect(screen.getByRole('alert')).toHaveTextContent('service failed');expect(screen.queryByRole('button',{name:'hidden'})).toBeNull();});
 it('reveals once after a slow request while keeping covered controls inert',async()=>{vi.useFakeTimers();const view=render(<LoadingBoundary pending><button>loaded</button></LoadingBoundary>);await act(async()=>{vi.advanceTimersByTime(160);});expect(document.querySelector('.light-tide')).not.toBeNull();view.rerender(<LoadingBoundary pending={false} hasData><button>loaded</button></LoadingBoundary>);expect(document.querySelector('.tide-reveal')).not.toBeNull();expect(screen.getByText('loaded').parentElement).toHaveAttribute('inert');await act(async()=>{vi.advanceTimersByTime(530);});expect(document.querySelector('.light-tide')).toBeNull();expect(screen.getByText('loaded').parentElement).not.toHaveAttribute('inert');});
 it('new request cancels previous reveal and unmount clears all timers',async()=>{vi.useFakeTimers();const view=render(<LoadingBoundary pending requestKey="first"><span>first</span></LoadingBoundary>);await act(async()=>{vi.advanceTimersByTime(160);});view.rerender(<LoadingBoundary pending={false} hasData requestKey="first"><span>first</span></LoadingBoundary>);view.rerender(<LoadingBoundary pending requestKey="second"><span>second</span></LoadingBoundary>);expect(document.querySelector('.tide-reveal')).toBeNull();await act(async()=>{vi.advanceTimersByTime(160);});expect(document.querySelector('.light-tide')).not.toBeNull();view.unmount();expect(vi.getTimerCount()).toBe(0);});
 it('cancelled initial load replaces skeleton with a retry affordance',async()=>{vi.useFakeTimers();const retry=vi.fn();const view=render(<LoadingBoundary pending><button>hidden</button></LoadingBoundary>);await act(async()=>{vi.advanceTimersByTime(160);});view.rerender(<LoadingBoundary pending={false} cancelled retry={retry}><button>hidden</button></LoadingBoundary>);expect(document.querySelector('.light-tide')).toBeNull();expect(screen.queryByRole('button',{name:'hidden'})).toBeNull();expect(screen.getByRole('button',{name:'重新加载'})).toBeVisible();});
});

describe('Keyboard and scroll behavior',()=>{
 it('keeps the button name and focuses the button when an icon is clicked',()=>{
  const handle=vi.fn();
  function action(pending:boolean){
   return <Button pending={pending} onClick={handle}><svg aria-hidden="true"/><span>交换来源和目标</span></Button>;
  }
  const view=render(action(false));
  const button=screen.getByRole('button',{name:'交换来源和目标'});
  fireEvent.click(button.querySelector('svg')!);
  expect(button).toHaveFocus();
  expect(handle).toHaveBeenCalledOnce();
  view.rerender(action(true));
  expect(screen.getByRole('button',{name:'交换来源和目标'})).toBeDisabled();
  expect(button).toHaveAttribute('aria-busy','true');
 });

 function Editor(){
  const[editing,setEditing]=useState(false);
  const[confirming,setConfirming]=useState(false);
  return <>
   <Button onClick={()=>setEditing(true)}>编辑配置</Button>
   <Drawer open={editing} title="编辑面板" onClose={()=>setEditing(false)}>
    <Button onClick={()=>setConfirming(true)}>吊销</Button>
    <Confirm open={confirming} title="核对证书" description={<span>example.test</span>} danger
      onClose={()=>setConfirming(false)} onConfirm={()=>{}} confirmLabel="确认吊销"/>
   </Drawer>
  </>;
 }

 it('restores the actual opener through nested controlled dialogs',async()=>{
  render(<Editor/>);
  const open=screen.getByRole('button',{name:'编辑配置'});
  fireEvent.click(open);
  const trigger=await screen.findByRole('button',{name:'吊销'});
  fireEvent.click(trigger);
  const confirmation=await screen.findByRole('dialog',{name:'核对证书'});
  expect(within(confirmation).getByRole('button',{name:'确认吊销'})).toBeEnabled();
  fireEvent.keyDown(document,{key:'Escape'});
  await waitFor(()=>expect(trigger).toHaveFocus());
  fireEvent.keyDown(document,{key:'Escape'});
  await waitFor(()=>expect(open).toHaveFocus());
 });

 it('starts the second review page at the beginning of its own scroll area',()=>{
  const onPage=vi.fn();
  render(<div data-testid="body" className="drawer-body">
   <Pagination resetDrawer page={1} total={100} onPage={onPage}/>
  </div>);
  const body=screen.getByTestId('body');
  body.scrollTop=8600;
  fireEvent.click(screen.getByRole('button',{name:'下一页'}));
  expect(body).toHaveFocus();
  expect(body.scrollTop).toBe(0);
  expect(onPage).toHaveBeenCalledWith(2);
 });

 it('moves to a submitted error without taking focus for a background refresh',()=>{
  const {rerender}=render(<><button>保存</button><ErrorState inline error={new Error('保存失败')}/></>);
  expect(screen.getByRole('alert')).toHaveFocus();
  const save=screen.getByRole('button',{name:'保存'});
  save.focus();
  rerender(<><button>保存</button><ErrorState inline error={new Error('刷新失败')} retry={()=>{}}/></>);
  expect(save).toHaveFocus();
 });

 it('renders distinct non-empty selected options and removes old selections',()=>{
  const field=(ids:string[])=><Field label="变更范围" showSelection>
   <select multiple value={ids} onChange={()=>{}}>
    <option value="">选择托管域名</option>
    <option value="src">example.test · 华东</option>
    <option value="dst">example.test · 华南</option>
   </select>
  </Field>;
  const view=render(field(['src','dst']));
  const preview=()=>view.container.querySelector('.field-selection');
  expect(preview()).toHaveTextContent('example.test · 华东');
  expect(preview()).toHaveTextContent('example.test · 华南');
  view.rerender(field(['dst']));
  expect(preview()).not.toHaveTextContent('华东');
  view.rerender(field([]));
  expect(preview()).toBeNull();
 });
});

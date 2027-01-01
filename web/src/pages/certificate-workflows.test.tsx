import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import CertificateWorkflowsPage from './certificate-workflows';

const resources=[
 {id:'c',name:'边缘证书',kind:'certificates',version:6},
 {id:'a',name:'目标 A',kind:'deployments',version:2,certificate_id:'c'},
 {id:'b',name:'目标 B',kind:'deployments',version:8,certificate_id:'c'},
 {id:'other',name:'其他证书的目标',kind:'deployments',version:3,certificate_id:'unrelated'},
 {id:'mail',name:'管理员邮箱',kind:'notification_channels',version:5},
];
const base='/api/v1/certificate-workflows';
const definition={certificate_id:'c',certificate_version:6,nodes:[{id:1,kind:'condition',days:30,next:2},{id:2,kind:'renew'}]};
const version={id:'v2',version:2,state:'published',revision:4,certificate_id:'c',automatic:true,created_at:'2026-11-10T12:00:00Z',definition};
function mount(versions:unknown[]=[],runs:unknown[]=[],fixture:{preview?:Promise<void>;resources?:typeof resources}={}){
 const writes:{path:string;body:Record<string,unknown>}[]=[];
 vi.stubGlobal('fetch',async(path:string,options:RequestInit)=>{
  if(options.method==='POST'){
   const body=JSON.parse(String(options.body));writes.push({path,body});
   if(path===base+'/preview'){
    await fixture.preview;
    return Response.json({steps:[{kind:'condition',node_id:1,state:'preview',message:'命中临期条件'}],changes:['新增 #3']});
   }
   if(path===base){const saved={...version,state:'draft',automatic:false,definition:body};versions.unshift(saved);return Response.json(saved,{status:201})}
   return Response.json({ok:true});
  }
  if(path!==base)throw new Error('Unexpected request '+path);
  return Response.json({resources:fixture.resources??resources,versions,runs});
 });
 const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
 render(<QueryClientProvider client={client}><MemoryRouter><CertificateWorkflowsPage/></MemoryRouter></QueryClientProvider>);
 return writes;
}
afterEach(()=>{cleanup();vi.unstubAllGlobals()});

it('通过顺序列表编辑双目标模板，试跑只传递资源引用，保存后再显式接管',async()=>{
 const writes=mount();
 fireEvent.change(await screen.findByLabelText('从模板新建'),{target:{value:'double'}});
 const list=within(screen.getByRole('region',{name:'节点列表'}));
 const canvas=within(screen.getByRole('region',{name:'流程画布'}));
 expect(canvas.getAllByRole('button')).toHaveLength(7);
 const days=list.getByLabelText('剩余天数不超过');days.focus();expect(days).toHaveFocus();fireEvent.change(days,{target:{value:'14'}});
 const deployment=list.getByRole('button',{name:/#3 部署/});deployment.focus();expect(deployment).toHaveFocus();fireEvent.click(deployment);
 expect(list.getByLabelText('部署目标')).toHaveValue('a');expect(list.queryByText('其他证书的目标')).toBeNull();
 expect(list.getByLabelText('失败时通知')).toHaveValue('7');
 fireEvent.click(screen.getByRole('button',{name:'试跑并比较'}));
 expect(await screen.findByText('命中临期条件')).toBeVisible();expect(screen.getByText('新增 #3')).toBeVisible();
 expect(writes.map(w=>w.path)).toEqual([base+'/preview']);
 expect(writes[0].body).toMatchObject({certificate_id:'c',certificate_version:6,nodes:[{days:14},{kind:'renew'},{target_id:'a',target_version:2},{target_id:'b',target_version:8},{kind:'verify',target_id:'a'},{kind:'verify',target_id:'b'},{kind:'notify',target_id:'mail'}]});
 fireEvent.click(screen.getByRole('button',{name:'保存新草稿'}));
 expect(await screen.findByText('草稿 v2 已保存。')).toBeVisible();
 expect(writes[1]).toEqual({path:base,body:writes[0].body});
 fireEvent.click(screen.getByLabelText('自动接管原有调度'));fireEvent.click(screen.getByRole('button',{name:'发布版本'}));
 expect(writes).toHaveLength(2);
 fireEvent.click(screen.getByRole('button',{name:'确认操作'}));
 await waitFor(()=>expect(writes[2]).toEqual({path:base+'/v2/publish',body:{revision:4,automatic:true}}));
});

it('历史执行按原版本回看，未知目标只恢复执行，不重发部署',async()=>{
 const prior={...version,id:'v1',version:1,state:'disabled',automatic:false,definition:{...definition,nodes:[{id:1,kind:'wait',seconds:87}]}};
 const writes=mount([version,prior],[{id:'run-id',workflow_id:'v1',revision:8,version:1,certificate_id:'c',state:'paused',current:1,steps:[{node_id:1,kind:'deploy',job_id:'unknown-job',state:'paused'}]}]);
 const selector=await screen.findByLabelText('查看版本');
 selector.scrollIntoView=vi.fn();
 fireEvent.click(screen.getByRole('button',{name:'查看 v1'}));
 expect(selector).toHaveFocus();
 expect(selector.scrollIntoView).toHaveBeenCalled();
 expect(screen.getByLabelText('查看版本')).toHaveValue('v1');expect(screen.getByTitle('87 秒')).toBeVisible();
 expect(screen.getByRole('button',{name:'切换到此版本'})).toBeDisabled();
 expect(screen.getByRole('link',{name:/查看任务/})).toHaveAttribute('href','/jobs/unknown-job');
 fireEvent.click(screen.getByRole('button',{name:'从当前节点恢复'}));fireEvent.click(screen.getByRole('button',{name:'确认操作'}));
 await waitFor(()=>expect(writes).toEqual([{path:'/api/v1/certificate-workflow-runs/run-id/resume',body:{revision:8}}]));
});

it('复制已发布版本后可以增删等待节点且不会原地覆盖版本',async()=>{
 const writes=mount([version]);await screen.findByRole('button',{name:'复制并编辑'});
 expect(screen.queryByRole('button',{name:'保存新草稿'})).toBeNull();
 fireEvent.click(screen.getByRole('button',{name:'复制并编辑'}));fireEvent.click(screen.getByRole('button',{name:'在当前节点后添加'}));
 expect(screen.getByLabelText('节点类型')).toHaveFocus();
 expect(screen.getByLabelText('等待秒数')).toHaveValue(60);expect(screen.getByLabelText('下一节点')).toHaveValue('2');
 fireEvent.click(screen.getByRole('button',{name:'移除节点'}));expect(screen.getByLabelText('命中后')).toHaveValue('2');
 fireEvent.click(screen.getByRole('button',{name:'放弃编辑'}));expect(screen.getByRole('button',{name:'立即执行'})).toBeEnabled();expect(writes).toEqual([]);
});

it('试跑期间保留并锁定草稿，响应后聚焦预览标题',async()=>{
 let finish!:()=>void;
 const preview=new Promise<void>(resolve=>{finish=resolve});
 mount([],[],{preview});
 const days=await screen.findByLabelText('剩余天数不超过');
 fireEvent.change(days,{target:{value:'31'}});
 fireEvent.click(screen.getByRole('button',{name:'试跑并比较'}));
 await waitFor(()=>expect(days).toBeDisabled());
 expect(screen.getByLabelText('剩余天数不超过')).toBe(days);
 expect(days).toHaveValue(31);
 expect(screen.getByRole('button',{name:'在当前节点后添加'})).toBeDisabled();
 finish();
 expect(await screen.findByRole('heading',{name:'试跑顺序'})).toHaveFocus();
 expect(days).toBeEnabled();
 expect(days).toHaveValue(31);
});

it('画布和顺序列表各自滚动到同一个选中节点',async()=>{
 mount([version]);
 const editor=await screen.findByRole('group',{name:'工作流节点'});
 const panes=[...editor.querySelectorAll<HTMLElement>('.cw-scroll,.cw-sequence ol')];
 expect(panes).toHaveLength(2);
 const buttons=panes.map((pane,i)=>{
  Object.defineProperty(pane,'clientHeight',{value:200});
  const items=within(pane).getAllByRole('button');
  items.forEach((item,index)=>{
   item.getBoundingClientRect=()=>new DOMRect(0,(300+i*90)*index-pane.scrollTop,120,44);
  });
  return items;
 });
 fireEvent.click(buttons[1][1]);
 panes.forEach((pane,i)=>{
  expect(pane.scrollTop).toBeGreaterThan(0);
  expect(buttons[i][1]).toHaveAttribute('aria-pressed','true');
  expect(buttons[i][1].getBoundingClientRect().bottom).toBeLessThanOrEqual(pane.clientHeight);
 });
 fireEvent.click(buttons[0][0]);
 panes.forEach((pane,i)=>{
  expect(pane.scrollTop).toBe(0);
  expect(buttons[i][0]).toHaveAttribute('aria-pressed','true');
 });
});

it('名称相同的证书和目标使用独立标识，并在选框外回显当前选择',async()=>{
 const name='regional-edge-'.repeat(6);
 mount([],[],{resources:[
  {...resources[0],name},{...resources[0],id:'second',name},
  {...resources[1],name},{...resources[2],version:2,name},
 ]});
 const certificate=await screen.findByLabelText('关联证书');
 const selection=(input:HTMLElement)=>input.closest('.field')?.querySelector('.field-selection');
 expect(selection(certificate)).toHaveTextContent(name+' · c');
 fireEvent.change(certificate,{target:{value:'second'}});
 expect(selection(certificate)).toHaveTextContent(name+' · second');
 fireEvent.change(certificate,{target:{value:'c'}});
 fireEvent.change(screen.getByLabelText('从模板新建'),{target:{value:'deploy'}});
 const target=screen.getByLabelText('部署目标');
 expect(selection(target)).toHaveTextContent(name+' · a · v2');
 fireEvent.change(target,{target:{value:'b'}});
 expect(selection(target)).toHaveTextContent(name+' · b · v2');
});

import {useState} from 'react';
import {cleanup,render,screen,fireEvent,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {MemoryRouter} from 'react-router-dom';
import {describe,it,expect,vi,afterEach} from 'vitest';
import {api} from '../lib/api';
import type {ResourceObject} from '../lib/types';
import {BulkActions,CertificateMaterial,MonitorHistory,RecordPicker} from './management';

vi.mock('../lib/api',async original=>({...await original<object>(),api:vi.fn()}));
const request=vi.mocked(api);
afterEach(()=>{cleanup();request.mockReset();});
function host(component:React.ReactNode){
 const client=new QueryClient({defaultOptions:{queries:{retry:false},mutations:{retry:false}}});
 return render(component,{wrapper:({children})=><QueryClientProvider client={client}><MemoryRouter>{children}</MemoryRouter></QueryClientProvider>});
}
const certificate:ResourceObject={
 id:'cert-2',kind:'certificates',name:'同名证书',owner_id:'admin',version:3,active:true,
 created_at:'2026-08-01T00:00:00Z',updated_at:'2026-08-01T00:00:00Z',
 data:{domains:['api.example.test','*.example.test']},
};
function expectCertificateIdentity(element:Element|null){
 expect(element).toBeVisible();
 for(const text of [certificate.name,'api.example.test','*.example.test',certificate.id])expect(element).toHaveTextContent(text);
}

describe('management operations',()=>{
 it('submits notice changes and exposes individual failures',async()=>{
  request.mockResolvedValueOnce({succeeded:1,failed:1,items:[{id:'first',status:200,result:{}},{id:'second',status:409,result:{message:'策略正在运行，请稍后重试'}}]});
  const done=vi.fn();host(<BulkActions kind="domains" ids={['first','second']} onComplete={done}/>);
  fireEvent.change(screen.getByRole('combobox',{name:'批量操作'}),{target:{value:'notice_on'}});
  fireEvent.click(screen.getByRole('button',{name:'执行所选操作'}));
  expect(request).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button',{name:'确认开启到期提醒'}));
  expect(await screen.findByText('成功 1 · 失败 1')).toBeVisible();
  expect(screen.getByText('策略正在运行，请稍后重试')).toBeVisible();
  expect(request).toHaveBeenCalledWith('/domain-batches',{method:'POST',json:{operation:'notice',ids:['first','second'],data:{expiry_notice_enabled:true}}});
  expect(done).toHaveBeenCalledOnce();
 });
 it('keeps the batch bar out of empty selections and prevents oversized requests',()=>{
  const done=vi.fn();
  const {rerender}=host(<BulkActions kind="monitors" ids={[]} onComplete={done}/>);
  expect(screen.queryByRole('group',{name:/工具栏$/})).toBeNull();
  rerender(<BulkActions kind="monitors" ids={Array.from({length:201},(_,i)=>String(i))} onComplete={done}/>);
  const bar=screen.getByRole('group',{name:/工具栏$/});
  expect(bar).toHaveTextContent('已选 201 项');
  fireEvent.change(within(bar).getByRole('combobox',{name:'批量操作'}),{target:{value:'pause'}});
  expect(within(bar).getByRole('button',{name:'执行所选操作'})).toBeDisabled();
  fireEvent.click(within(bar).getByRole('button',{name:'清空选择'}));
  expect(done).toHaveBeenCalledOnce();
  expect(request).not.toHaveBeenCalled();
 });
 it('shows the exact certificate in the batch bar and retains its confirmation on failure',async()=>{
  const other={...certificate,id:'cert-1',data:{domains:['old.example.test']}};
  const done=vi.fn();
  request.mockRejectedValueOnce(new Error('当前证书无法部署'));
  host(<BulkActions kind="deployments" ids={['deploy-1']} certificates={[other,certificate]} onComplete={done}/>);
  fireEvent.change(screen.getByRole('combobox',{name:'批量操作'}),{target:{value:'change_certificate'}});
  const submit=screen.getByRole('button',{name:'执行所选操作'});
  expect(submit).toBeDisabled();
  const select=screen.getByLabelText('批量替换证书');
  expectCertificateIdentity(within(select).getByRole('option',{name:/cert-2/}));
  fireEvent.change(select,{target:{value:certificate.id}});
  expectCertificateIdentity(document.getElementById(select.getAttribute('aria-describedby')!));
  fireEvent.click(submit);
  const dialog=screen.getByRole('dialog');
  expectCertificateIdentity(dialog);
  expect(dialog).not.toHaveTextContent(other.id);
  expect(request).not.toHaveBeenCalled();
  fireEvent.click(within(dialog).getByRole('button',{name:'确认更换证书'}));
  expect(await within(dialog).findByText('当前证书无法部署')).toBeVisible();
  expect(request).toHaveBeenCalledWith('/objects/deployments/batch',{
   method:'POST',json:{operation:'change_certificate',ids:['deploy-1'],data:{certificate_id:certificate.id}},
  });
  expect(done).not.toHaveBeenCalled();
 });
 it('invalidates confirmation when a refreshed certificate list no longer contains the chosen ID',()=>{
  const ids=['deploy-1'];
  const done=vi.fn();
  const {rerender}=host(<BulkActions kind="deployments" ids={ids} certificates={[certificate]} onComplete={done}/>);
  fireEvent.change(screen.getByRole('combobox',{name:'批量操作'}),{target:{value:'change_certificate'}});
  fireEvent.change(screen.getByLabelText('批量替换证书'),{target:{value:certificate.id}});
  fireEvent.click(screen.getByRole('button',{name:'执行所选操作'}));
  expect(screen.getByRole('button',{name:'确认更换证书'})).toBeVisible();
  rerender(<BulkActions kind="deployments" ids={ids} certificates={[{...certificate,id:'replacement'}]} onComplete={done}/>);
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(screen.getByLabelText('批量替换证书')).toHaveValue('');
  expect(screen.getByRole('button',{name:'执行所选操作'})).toBeDisabled();
  expect(request).not.toHaveBeenCalled();
 });
 it('identifies the certificate before accepting replacement material',()=>{
  host(<CertificateMaterial item={certificate} onClose={vi.fn()}/>);
  const dialog=screen.getByRole('dialog',{name:'替换证书材料'});
  expectCertificateIdentity(dialog);
  expect(within(dialog).getByLabelText('新的私钥')).toHaveValue('');
  expect(request).not.toHaveBeenCalled();
 });
 it('binds complete provider records and searches through the API',async()=>{
  const record={id:'record-7',name:'www',type:'A',value:'192.0.2.7',ttl:600,line:'default',enabled:true};
  request.mockResolvedValue({items:[record],pagination:{total:1}});
  const changed=vi.fn();host(<RecordPicker domainID="domain-1" value="" onChange={changed}/>);
  await waitFor(()=>expect(screen.getByLabelText('选择绑定记录')).not.toBeDisabled());
  fireEvent.change(screen.getByLabelText('选择绑定记录'),{target:{value:'record-7'}});
  expect(changed).toHaveBeenCalledWith(record);
  fireEvent.change(screen.getByLabelText('搜索解析记录'),{target:{value:'www'}});
  await waitFor(()=>expect(request).toHaveBeenLastCalledWith('/domains/domain-1/records?search=www&page=1&page_size=50',expect.objectContaining({signal:expect.any(AbortSignal)})));
 });
 it('distinguishes identical records, preserves TXT spacing and keeps the bound ID across pages',async()=>{
  const record={type:'TXT',name:'_check',value:'first  part\nsecond part',ttl:600,line:'default',enabled:true,proxied:false};
  request.mockResolvedValueOnce({
   items:[{...record,id:'rec-1'},{...record,id:'rec-2'},{...record,name:'no-id'}],pagination:{total:51},
  }).mockResolvedValueOnce({items:[{...record,id:'rec-51'}],pagination:{total:51}});
  function Picker(){
   const [value,setValue]=useState('');
   return <RecordPicker domainID="domain-1" value={value} onChange={r=>setValue(r.id??'')}/>;
  }
  host(<Picker/>);
  const select=screen.getByLabelText('选择绑定记录');
  await within(select).findByRole('option',{name:/rec-1/});
  expect(within(select).getByRole('option',{name:/rec-2/})).toHaveValue('rec-2');
  expect(within(select).getByRole('option',{name:/no-id/})).toBeDisabled();
  fireEvent.change(select,{target:{value:'rec-2'}});
  const preview=document.getElementById(select.getAttribute('aria-describedby')!);
  expect(preview).toBeVisible();
  expect(preview?.textContent).toContain(record.value);
  expect(preview).toHaveTextContent('rec-2');
  fireEvent.click(screen.getByRole('button',{name:'下一页'}));
  await within(select).findByRole('option',{name:/rec-51/});
  expect(select).toHaveValue('rec-2');
  expect(select).toHaveAccessibleDescription(/rec-2/);
  expect(document.getElementById(select.getAttribute('aria-describedby')!)?.textContent).toContain(record.value);
 });
 it('identifies the monitor in the drawer body and resets pagination when filtering its history',async()=>{
  const item={...certificate,id:'monitor-9',kind:'monitors',name:'W'.repeat(240),data:{}};
  const entry={id:'event-1',created_at:item.created_at,detail:{switched:true,job_id:'job-1'}};
  request.mockResolvedValueOnce({items:[entry],pagination:{total:26}})
   .mockResolvedValueOnce({items:[{...entry,id:'event-2',detail:{switched:false,job_id:'job-2'}}],pagination:{total:26}})
   .mockResolvedValueOnce({items:[entry],pagination:{total:1}});
  host(<MonitorHistory item={item} onClose={vi.fn()}/>);
  const dialog=screen.getByRole('dialog',{name:'切换历史'});
  const body=dialog.querySelector<HTMLElement>('.drawer-body')!;
  expect(body).toHaveTextContent(item.name);
  expect(body).toHaveTextContent(item.id);
  expect(await screen.findByRole('link',{name:'查看任务日志'})).toHaveAttribute('href','/jobs/job-1');
  body.scrollTop=1600;
  fireEvent.click(screen.getByRole('button',{name:'下一页'}));
  await waitFor(()=>expect(screen.getByRole('link',{name:'查看任务日志'})).toHaveAttribute('href','/jobs/job-2'));
  await waitFor(()=>expect(body).toHaveFocus());
  expect(body.scrollTop).toBe(0);
  expect(request).toHaveBeenLastCalledWith('/objects/monitors/monitor-9/history?page=2&page_size=25',expect.anything());
  fireEvent.change(screen.getByLabelText('切换动作筛选'),{target:{value:'failure'}});
  await waitFor(()=>expect(screen.getByRole('link',{name:'查看任务日志'})).toHaveAttribute('href','/jobs/job-1'));
  expect(request).toHaveBeenLastCalledWith('/objects/monitors/monitor-9/history?page=1&page_size=25&outcome=failure',expect.anything());
  fireEvent.click(screen.getByRole('button',{name:'清理历史'}));
  const confirmation=screen.getByRole('dialog',{name:'清理切换历史'});
  expect(confirmation).toHaveTextContent(item.name);
  expect(confirmation).toHaveTextContent(item.id);
  expect(within(confirmation).getByRole('button',{name:'确认清理'})).toBeVisible();
  fireEvent.click(within(confirmation).getByRole('button',{name:'取消'}));
  expect(request).toHaveBeenCalledTimes(3);
 });
});

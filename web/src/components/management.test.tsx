import {render,screen,fireEvent,waitFor} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {MemoryRouter} from 'react-router-dom';
import {describe,it,expect,vi,afterEach} from 'vitest';
import {api} from '../lib/api';
import {BulkActions,RecordPicker} from './management';

vi.mock('../lib/api',async original=>({...await original<object>(),api:vi.fn()}));
const request=vi.mocked(api);
afterEach(()=>vi.clearAllMocks());
function host(component:React.ReactNode){return render(<QueryClientProvider client={new QueryClient({defaultOptions:{queries:{retry:false},mutations:{retry:false}}})}><MemoryRouter>{component}</MemoryRouter></QueryClientProvider>);}

describe('management operations',()=>{
 it('submits notice changes and exposes individual failures',async()=>{
  request.mockResolvedValueOnce({succeeded:1,failed:1,items:[{id:'first',status:200,result:{}},{id:'second',status:409,result:{message:'策略正在运行，请稍后重试'}}]});
  const done=vi.fn();host(<BulkActions kind="domains" ids={['first','second']} onComplete={done}/>);
  fireEvent.change(screen.getByLabelText('批量操作'),{target:{value:'notice_on'}});
  fireEvent.click(screen.getByRole('button',{name:'执行所选操作'}));
  expect(request).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button',{name:'确认操作'}));
  expect(await screen.findByText('成功 1 · 失败 1')).toBeVisible();
  expect(screen.getByText('策略正在运行，请稍后重试')).toBeVisible();
  expect(request).toHaveBeenCalledWith('/domain-batches',{method:'POST',json:{operation:'notice',ids:['first','second'],data:{expiry_notice_enabled:true}}});
  expect(done).toHaveBeenCalledOnce();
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
});

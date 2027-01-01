import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {afterEach,expect,it,vi} from 'vitest';
import {api} from '../lib/api';
import {WeightRecords} from './weight-records';

vi.mock('../lib/api',async original=>({...await original<object>(),api:vi.fn()}));
afterEach(()=>{cleanup();vi.resetAllMocks();});

it('returns focus to the weight list when paging through long CNAME results',async()=>{
 const value='edge.'+'x'.repeat(56)+'.'+'y'.repeat(56)+'.example.test';
 const record={id:'r1',name:'www',type:'CNAME',line:'default',value,weight:20};
 vi.mocked(api)
  .mockResolvedValueOnce({items:[record],pagination:{total:51}})
  .mockResolvedValueOnce({items:[{...record,id:'r51',weight:80}],pagination:{total:51}});
 const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
 render(<QueryClientProvider client={client}><WeightRecords domainID="src" canWrite/></QueryClientProvider>);
 fireEvent.change(screen.getByLabelText('权重记录类型'),{target:{value:'CNAME'}});
 fireEvent.click(screen.getByRole('button',{name:'加载记录权重'}));
 const start=screen.getByRole('region',{name:'逐记录权重列表'});
 const list=within(start);
 expect(await list.findByText(value)).toHaveClass('record-value');
 expect(list.getByLabelText('权重 r1')).toHaveValue(20);
 const next=list.getByRole('button',{name:'下一页'});
 start.scrollIntoView=vi.fn();
 next.focus();
 fireEvent.click(next);
 expect(await list.findByLabelText('权重 r51')).toHaveValue(80);
 await waitFor(()=>expect(start).toHaveFocus());
 expect(start.scrollIntoView).toHaveBeenCalled();
 expect(list.getByRole('button',{name:'下一页'})).toBeDisabled();
 expect(api).toHaveBeenLastCalledWith('/domains/src/records?name=www&type=CNAME&line=default&page=2&page_size=50',expect.anything());
});

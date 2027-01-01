import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {cleanup,fireEvent,render,screen,within} from '@testing-library/react';
import {afterEach,expect,it,vi} from 'vitest';
import {RecordDetail} from './record-detail';

const record={id:'txt',type:'TXT',name:'@',value:'v=spf1  include:mail.example.test -all',ttl:600,enabled:true,proxied:false};

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

function openDetail(values?:string[]){
  const request=vi.fn().mockResolvedValueOnce(Response.json({record:{...record,values}}));
  vi.stubGlobal('fetch',request);
  render(<QueryClientProvider client={new QueryClient()}>
    <RecordDetail domainID="src" domainName="example.test" record={record} onClose={vi.fn()}/>
  </QueryClientProvider>);
  return request;
}

it('keeps distinct TXT entries separate from line breaks inside one entry',async()=>{
  const values=[record.value,'second  entry\nsecond line',record.value];
  const request=openDetail(values);
  const list=await screen.findByRole('list',{name:'记录值'});
  expect(list.parentElement).toHaveClass('record-value');
  expect(within(list).getAllByRole('listitem').map(item=>item.textContent)).toEqual(values);

  const updated='refreshed  value\nnext line';
  request.mockResolvedValueOnce(Response.json({record:{...record,values:[updated]}}));
  fireEvent.click(screen.getByRole('button',{name:'读取最新配置'}));
  const single=await screen.findByText(updated,{normalizer:text=>text});
  expect(single).toHaveClass('record-value');
  expect(screen.queryByRole('list',{name:'记录值'})).not.toBeInTheDocument();
});

it.each([{values:undefined},{values:[]}])('preserves the original value when values is $values',async ({values})=>{
  openDetail(values);
  const single=await screen.findByText(record.value,{normalizer:text=>text});
  expect(single).toHaveClass('record-value');
});

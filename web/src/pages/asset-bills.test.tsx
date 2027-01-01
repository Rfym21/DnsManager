import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {afterEach,expect,it,vi} from 'vitest';
import type {AssetItem,BillItem} from '../lib/asset-bills';
import {AssetBills} from './asset-bills';

const name='w'.repeat(60)+'.test';
const asset:AssetItem={name,owner:'团队',registrar:'DomainLabs'.repeat(8),expires_on:'2027-06-01',currency:'CNY',version:1,renewal:'manual',sources:[],observed:[]};
const bill:BillItem={name,registrar:asset.registrar,currency:'CNY',period_start:'2026-01-01',period_end:'2027-01-01',
  due_date:asset.expires_on,remind_on:'2027-05-30',reminded:false,due:'23456789.01',paid:'22345678.90',refund:'10000000.00',net:'12345678.90',version:2};

async function mount(items:BillItem[],assets:AssetItem[]){
  const totals=[{currency:'CNY',due:bill.due,paid:bill.paid,refund:bill.refund,net:bill.net,count:items.length}];
  vi.stubGlobal('fetch',vi.fn(async(url:string,init:RequestInit)=>{
    if(url!=='/api/v1/assets/bills')throw new Error('unexpected mock request');
    if(init.method==='POST')return Response.json({items,totals,created:0,updated:1,skipped:0});
    return Response.json({items,totals});
  }));
  const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
  render(<QueryClientProvider client={client}><AssetBills assets={assets} user="test" clearInitial={()=>{}}/></QueryClientProvider>);
  return screen.findByRole('table',{name:'账单明细'});
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('前后翻页均回到账单明细起点，显示新一页的首条记录',async()=>{
  const items=Array.from({length:50},(_,i)=>({...bill,name:'bill-'+(i+1)+'.test'}));
  const table=await mount(items,[]);
  const scroll=vi.fn();
  table.scrollIntoView=scroll;
  for(const [label,index] of [['下一页',25],['上一页',0]] as const){
    const button=screen.getByRole('button',{name:label});
    button.focus();
    fireEvent.click(button);
    await waitFor(()=>expect(table).toHaveFocus());
    expect(within(table).getAllByRole('row')[1]).toHaveTextContent(items[index].name);
    expect(scroll).toHaveBeenCalled();
    scroll.mockClear();
  }
});

it('登记域名切换时展示完整标识和对应注册商',async()=>{
  await mount([bill],[{...asset,name:'other.test',registrar:'DEF'},asset]);
  fireEvent.click(screen.getByRole('button',{name:'登记账单'}));
  const drawer=within(await screen.findByRole('dialog'));
  const select=drawer.getByLabelText('登记域名');
  expect(select).toHaveValue('other.test');
  fireEvent.change(select,{target:{value:name}});
  expect(await drawer.findByText(name,{selector:'span'})).toBeVisible();
  expect(drawer.getByText('注册商为 '+asset.registrar)).toBeVisible();
});

it('更新历史账单时保留原域名，预览聚焦摘要并完整保留金额和日期',async()=>{
  await mount([bill],[{...asset,name:'other.test'}]);
  fireEvent.click(screen.getByRole('button',{name:'更新账单'}));
  const drawer=within(await screen.findByRole('dialog'));
  const select=drawer.getByLabelText('登记域名');
  expect(select).toBeDisabled();
  expect(select).toHaveValue(name);
  expect(await drawer.findByText(name,{selector:'span'})).toBeVisible();
  fireEvent.click(drawer.getByRole('button',{name:'预览账单'}));
  expect(await drawer.findByRole('status')).toHaveFocus();
  expect(drawer.getByText(name+' · '+asset.registrar)).toBeVisible();
  expect(drawer.getByText('净支出 '+bill.net)).toBeVisible();
  expect(drawer.getByText('应付日 '+bill.due_date)).toBeVisible();
});

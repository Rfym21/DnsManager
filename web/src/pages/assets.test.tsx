import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthProvider} from '../lib/context';
import AssetsPage from './assets';

const source={account:'A',provider:'cloudflare',zone:'www.example.test',domain_id:'a',expires_on:'2024-02-29',active:true};
const profile={version:3,name:'example.test',expires_on:'2024-03-02',registrar:'ABC',owner:'受限信息',currency:'CNY',renewal:'manual'};
const bill={name:profile.name,registrar:'ABC',period_start:'2023-12-31',period_end:'2024-12-30',due_date:profile.expires_on,currency:'CNY',due:'10.00',paid:'10.00',refund:'0.01',net:'9.99',remind_on:'',reminded:false,version:1};
const report={items:[bill],totals:[{currency:'CNY',due:'10.00',paid:'10.00',refund:'0.01',net:'9.99',count:1}]};

function mount(role='admin',domain_id='',items=[{...profile,sources:[source],observed:[{...source,active:false}]}]){
  const calls:{url:string;method:string;body?:any}[]=[];
  vi.stubGlobal('fetch',vi.fn(async(url:string,init:RequestInit)=>{
    const method=init.method??'GET';
    calls.push({url,method,body:init.body?JSON.parse(String(init.body)):undefined});
    if(url==='/api/v1/auth/me')return Response.json({user:{id:'person',role},domain_id,csrf_token:'fixture'});
    if(method!=='GET'){
      expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('fixture');
      if(method==='POST')return Response.json({...report,created:1,updated:0,skipped:0});
      return Response.json({ok:true});
    }
    if(url==='/api/v1/assets')return Response.json({items,reminders_enabled:false});
    if(url.startsWith('/api/v1/assets/bills/export'))return Response.json({filename:'test.xlsx',content:'',content_type:'application/octet-stream'});
    if(url.startsWith('/api/v1/assets/bills'))return Response.json(report);
    throw new Error('unexpected mock request');
  }));
  const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
  render(<QueryClientProvider client={client}><AuthProvider><AssetsPage/></AuthProvider></QueryClientProvider>);
  return calls;
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it.each([['restricted',''],['admin','zone-id']])('禁止 %s 在受限会话读取费用和联系人',async(role,id)=>{
  const calls=mount(role,id);
  expect(await screen.findByText('需要管理员权限')).toBeInTheDocument();
  expect(calls.map(v=>v.url)).toEqual(['/api/v1/auth/me']);
});

it('资产前后翻页时定位到表格开头并保留搜索条件',async()=>{
  const items=Array.from({length:51},(_,i)=>({...profile,name:i?`asset-${i}.test`:'other.test',sources:[],observed:[]}));
  mount('admin','',items);
  const table=await screen.findByRole('table',{name:'域名资产'});
  table.scrollIntoView=vi.fn();
  const search=screen.getByLabelText('搜索资产');
  fireEvent.change(search,{target:{value:'asset-'}});
  for(const [label,name] of [['下一页','asset-26.test'],['上一页','asset-1.test']]){
    const button=screen.getByRole('button',{name:label});
    button.focus();
    fireEvent.click(button);
    await waitFor(()=>expect(table).toHaveFocus());
    expect(table.querySelector('tbody tr')).toHaveTextContent(name);
    expect(search).toHaveValue('asset-');
  }
  expect(table.scrollIntoView).toHaveBeenCalledTimes(2);
});

it('允许采用托管来源日期，保存时只传资产资料和版本',async()=>{
  const calls=mount();
  fireEvent.click(await screen.findByText('编辑'));
  expect(await screen.findByText('首次登记的来源')).toBeInTheDocument();
  fireEvent.click(screen.getAllByText('采用此日期')[0]);
  fireEvent.click(screen.getByText('保存资料'));
  await waitFor(()=>expect(calls.find(v=>v.method==='PUT')?.body).toEqual({...profile,expires_on:source.expires_on}));
});

it('账单先预览，确认后提交原始金额和版本',async()=>{
  const calls=mount();
  fireEvent.click(await screen.findByText('记账'));
  const drawer=within(await screen.findByRole('dialog'));
  for(const [label,value] of [['账期开始',bill.period_start],['账期结束',bill.period_end],['应付',bill.due],['实付',bill.paid],['退款',bill.refund]]){
    fireEvent.change(drawer.getByLabelText(label),{target:{value}});
  }
  fireEvent.click(drawer.getByText('预览账单'));
  await drawer.findByText('确认入账');
  const writes=()=>calls.filter(v=>v.method==='POST').map(v=>v.body);
  expect(writes()).toHaveLength(1);
  expect(writes()[0]).toMatchObject({commit:false,items:[{version:0,currency:'CNY',refund:'0.01',period_start:'2023-12-31'}]});
  fireEvent.click(drawer.getByText('确认入账'));
  await waitFor(()=>expect(writes()[1]).toEqual({...writes()[0],commit:true}));
});

it('筛选与导出使用相同条件，提醒开关需要确认',async()=>{
  const calls=mount();
  vi.stubGlobal('URL',class extends URL {static createObjectURL(){return 'blob:asset';} static revokeObjectURL(){}});
  const click=vi.spyOn(HTMLAnchorElement.prototype,'click').mockImplementation(()=>{});
  fireEvent.click(await screen.findByText('续费账单'));
  await screen.findByText('更新账单');
  for(const [label,value] of [['应付月份','2024-03'],['账单注册商','ABC'],['账单币种','cny']])fireEvent.change(screen.getByLabelText(label),{target:{value}});
  expect(screen.getByText('导出 XLSX')).toBeDisabled();
  fireEvent.click(screen.getByText('筛选'));
  await waitFor(()=>expect(screen.getByText('导出 XLSX')).toBeEnabled());
  fireEvent.click(screen.getByText('导出 XLSX'));
  await waitFor(()=>expect(click).toHaveBeenCalled());
  const params='?month=2024-03&registrar=ABC&currency=CNY';
  expect(calls.map(v=>v.url)).toEqual(expect.arrayContaining(['/api/v1/assets/bills'+params,'/api/v1/assets/bills/export'+params]));
  fireEvent.click(screen.getByText('启用提醒'));
  expect(calls.find(v=>v.method==='PUT')).toBeUndefined();
  fireEvent.click(await screen.findByText('确认操作'));
  await waitFor(()=>expect(calls.find(v=>v.method==='PUT')).toMatchObject({url:'/api/v1/assets/reminders',body:{enabled:true}}));
});

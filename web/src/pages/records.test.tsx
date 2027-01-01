import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {MemoryRouter,Route,Routes} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthProvider} from '../lib/context';
import type {DNSRecord,User} from '../lib/types';
import {RecordsPage} from './records';

const original='alpha  beta\ngamma';
const items:DNSRecord[]=[
  {id:'r1',name:'www',type:'A',value:'192.0.2.10',ttl:300,line:'default',enabled:true,proxied:false},
  {id:'r2',name:'mail',type:'TXT',value:original,ttl:300,line:'default',enabled:true,proxied:false},
];

async function openRecords(role:User['role']='admin',permissions=['dns:read'],scoped=role==='domain',rows=items){
  const writes:DNSRecord[]=[];
  vi.stubGlobal('fetch',async (input:string,options:RequestInit)=>{
    const path=input.split('?')[0].replace('/api/v1','');
    if(path==='/auth/me')return Response.json({user:{id:'me',role},domain_id:scoped?'src':undefined});
    if(path==='/domains/src')return Response.json({id:'src',name:'example.test',provider:'cloudflare',permissions});
    if(path==='/domains/src/capabilities')return Response.json({
      capabilities:{record_types:['A','TXT']},lines:[{id:'default',name:'默认'}],min_ttl:60,proxy:true,
    });
    if(path==='/domains/src/dates')return Response.json({expiry_notice_enabled:false});
    if(path==='/domains/src/records')return Response.json({items:rows,pagination:{total:rows.length}});
    if(path==='/domains/src/records/r2'&&options.method==='PATCH'){
      const record=JSON.parse(String(options.body));
      writes.push(record);
      return Response.json(record);
    }
    throw new Error(path);
  });
  const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
  render(<QueryClientProvider client={client}><AuthProvider>
    <MemoryRouter initialEntries={['/domains/src']}>
      <Routes><Route path="/domains/:id" element={<RecordsPage/>}/></Routes>
    </MemoryRouter>
  </AuthProvider></QueryClientProvider>);
  await screen.findByRole('heading',{name:'example.test'});
  await screen.findByRole('button',{name:'详情 TXT mail'});
  return {writes,table:within(screen.getByRole('table'))};
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('只读用户保留查询记录的入口，隐藏全选、逐行选择和 Cloudflare 管理入口',async()=>{
  const {table}=await openRecords('restricted');
  expect(table.queryAllByRole('checkbox')).toHaveLength(0);
  expect(table.queryByRole('button',{name:'编辑 TXT mail'})).not.toBeInTheDocument();
  expect(screen.queryByRole('button',{name:'新增记录'})).not.toBeInTheDocument();
  expect(screen.queryByRole('link',{name:'Cloudflare 增强'})).not.toBeInTheDocument();
});

it.each([
  ['restricted',false],
  ['domain',true],
  ['admin',true],
] as const)('有写权限的 %s 会话可选记录，仍不显示管理员专属入口（单域限制 %s）',async (role,scoped)=>{
  const {table}=await openRecords(role,['dns:read','dns:write'],scoped);
  expect(table.getByRole('checkbox',{name:'选择当前页全部记录'})).toBeEnabled();
  expect(table.getByRole('button',{name:'编辑 TXT mail'})).toBeEnabled();
  if(scoped){
    expect(screen.queryByRole('button',{name:'登录链接'})).not.toBeInTheDocument();
    expect(screen.queryByRole('link',{name:'批量工具'})).not.toBeInTheDocument();
  }
  expect(screen.queryByRole('link',{name:'Cloudflare 增强'})).not.toBeInTheDocument();
});

it('管理员可访问 Cloudflare，逐条选择、全选与清空会更新表头半选状态',async()=>{
  const {table}=await openRecords();
  expect(screen.getByRole('link',{name:'Cloudflare 增强'})).toHaveAttribute('href','/cloudflare?domain_id=src');
  const all=table.getByRole('checkbox',{name:'选择当前页全部记录'});
  const first=table.getByRole('checkbox',{name:'选择 A www'});
  const second=table.getByRole('checkbox',{name:'选择 TXT mail'});
  expect(all).not.toBePartiallyChecked();
  fireEvent.click(first);
  expect(all).toBePartiallyChecked();
  expect(second).not.toBeChecked();
  fireEvent.click(all);
  expect(all).toBeChecked();
  expect(all).not.toBePartiallyChecked();
  expect(first).toBeChecked();
  expect(second).toBeChecked();
  fireEvent.click(second);
  expect(all).toBePartiallyChecked();
  fireEvent.click(screen.getByRole('button',{name:'清空选择'}));
  expect(all).not.toBePartiallyChecked();
  expect(all).not.toBeChecked();
  expect(first).not.toBeChecked();
});

it('TXT 预览保留新旧空白，开启标记后提交的仍是原始空格和换行',async()=>{
  const {table,writes}=await openRecords();
  fireEvent.click(table.getByRole('button',{name:'编辑 TXT mail'}));
  const dialog=await screen.findByRole('dialog',{name:'编辑解析记录'});
  const form=within(dialog);
  const input=form.getByRole('textbox',{name:'记录值'});
  expect(input).toHaveValue(original);
  const edited='alpha beta\n\ngamma';
  fireEvent.change(input,{target:{value:edited}});
  const preview=()=>Array.from(dialog.querySelectorAll('.change-preview .record-value'),node=>node.textContent);
  expect(preview()).toEqual([edited,original]);
  fireEvent.click(form.getByRole('checkbox',{name:/显示空白符/}));
  expect(preview()).toEqual(['alpha·beta↵\n↵\ngamma','alpha··beta↵\ngamma']);
  expect(input).toHaveValue(edited);
  fireEvent.click(form.getByRole('button',{name:'确认保存'}));
  await waitFor(()=>expect(writes).toEqual([expect.objectContaining({id:'r2',type:'TXT',value:edited})]));
});

it('记录列表与删除确认都保留 TXT 换行和重复空格',async()=>{
  const {table}=await openRecords();
  expect(table.getByText(original,{normalizer:text=>text})).toHaveClass('record-value');
  fireEvent.click(table.getByRole('button',{name:'删除 TXT mail'}));
  const dialog=await screen.findByRole('dialog',{name:'删除解析记录'});
  expect(dialog.textContent).toContain(original);
});

it('没有平台 ID 的记录不可勾选，全选与计数只包含可操作的行',async()=>{
  const {table}=await openRecords('admin',[],false,[{...items[0],id:undefined},items[1]]);
  const all=table.getByRole('checkbox',{name:'选择当前页全部记录'});
  fireEvent.click(all);
  expect(all).toBeChecked();
  expect(all).not.toBePartiallyChecked();
  expect(table.getByRole('checkbox',{name:'选择 A www'})).toBeDisabled();
  expect(table.getByRole('checkbox',{name:'选择 A www'})).not.toBeChecked();
  expect(table.getByRole('checkbox',{name:'选择 TXT mail'})).toBeChecked();
  expect(screen.getByText('已选择当前页 1 条')).toBeVisible();
});

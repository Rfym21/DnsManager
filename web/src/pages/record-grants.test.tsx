import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthProvider} from '../lib/context';
import RecordGrants from './record-grants';

function openEditor(role='admin',name='example.test'){
  const requests:string[]=[];
  const writes:{rules:unknown[];restore_domain:boolean;revision:string}[]=[];
  const domain={id:'zone-one',name,account_id:'first-12345678',provider:'cloudflare'};
  let data={user_id:'member',domain_id:'zone-one',revision:'v1',permissions:['dns:read','dns:write'],rules:[] as unknown[],restricted:false,external:false};
  vi.stubGlobal('fetch',async (input:string,options:RequestInit)=>{
    const path=input.replace('/api/v1','');requests.push(path);
    if(path==='/auth/me')return Response.json({user:{id:'actor',role}});
    if(path==='/users')return Response.json({items:[{id:'actor',role:'admin'},{id:'member',username:'alice',role:'restricted',enabled:true}]});
    if(path==='/domains')return Response.json({items:[domain,{...domain,id:'zone-two',account_id:'second-12345678'}]});
    if(path==='/accounts')return Response.json({items:[{id:'first-12345678',name:'托管账户'},{id:'second-12345678',name:'托管账户'}]});
    if(path==='/users/member/record-grants/zone-one'){
      if(options.method==='PUT'){
        const body=JSON.parse(String(options.body));writes.push(body);
        data={...data,revision:'v'+(writes.length+1),rules:body.rules,restricted:!body.restore_domain};
      }
      return Response.json(data);
    }
    if(path==='/users/member/record-grants/zone-two')return Response.json({...data,domain_id:'zone-two',external:true,rules:[],permissions:[]});
    throw new Error(path);
  });
  const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
  render(<QueryClientProvider client={client}><AuthProvider><MemoryRouter initialEntries={['/record-grants?user=member']}><RecordGrants/></MemoryRouter></AuthProvider></QueryClientProvider>);
  return {requests,writes};
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('连续新增时聚焦新规则的主机名，编辑已有字段时保留焦点',async()=>{
  openEditor();
  const add=await screen.findByRole('button',{name:'添加规则'});
  for(let i=1;i<=5;i++){
    fireEvent.click(add);
    const rule=within(screen.getByRole('group',{name:'规则 '+i}));
    const host=rule.getByLabelText('主机名');
    expect(host).toHaveFocus();
    fireEvent.change(host,{target:{value:i===5?'host1':'host'+i}});
    fireEvent.click(rule.getByLabelText('A'));
  }
  expect(screen.getByText(/主机和记录类型有重叠/)).toHaveClass('grant-warning');
  const first=screen.getAllByLabelText('主机名')[0];
  first.focus();
  fireEvent.change(first,{target:{value:'updated'}});
  expect(first).toHaveFocus();
  expect(screen.queryByText(/主机和记录类型有重叠/)).toBeNull();
});

it('同平台同名长域名切换后，选项回显、预览和确认均标明当前账户',async()=>{
  const name='service-'.repeat(7)+'api.'+'production-'.repeat(5)+'edge.example.test';
  const {writes}=openEditor('admin',name);
  const first=name+' · cloudflare · 托管账户 · first-12345678';
  const second=name+' · cloudflare · 托管账户 · second-12345678';
  const selected={selector:'.field-selection > span'};
  expect(await screen.findByText(first,selected)).toBeVisible();
  expect(screen.getByText('alice',selected)).toBeVisible();
  const domain=screen.getByLabelText('域名与账户');
  fireEvent.change(domain,{target:{value:'zone-two'}});
  expect(await screen.findByText(second,selected)).toBeVisible();
  expect(screen.queryByText(first,selected)).toBeNull();
  const preview=await screen.findByRole('region',{name:'生效权限预览'});
  expect(preview).toHaveTextContent('alice · '+second);
  fireEvent.click(within(preview).getByText('撤销全部记录权限'));
  const dialog=await screen.findByRole('dialog');
  expect(dialog).toHaveTextContent('alice · '+second);
  fireEvent.click(within(dialog).getByText('取消'));
  fireEvent.click(screen.getByText('添加规则'));
  fireEvent.change(screen.getByLabelText('主机名'),{target:{value:'staging'}});
  fireEvent.change(domain,{target:{value:'zone-one'}});
  expect(await screen.findByText(first,selected)).toBeVisible();
  expect(screen.queryByDisplayValue('staging')).toBeNull();
  expect(writes).toEqual([]);
});

it('预览替换整域的范围，取消后不写入，保存和撤销都绑定版本',async()=>{
  const {writes}=openEditor();
  fireEvent.click(await screen.findByText('添加规则'));
  fireEvent.change(screen.getByLabelText('主机名'),{target:{value:'dev'}});
  fireEvent.change(screen.getByLabelText('继承范围'),{target:{value:'tree'}});
  fireEvent.click(screen.getByLabelText('A'));
  fireEvent.click(screen.getByLabelText('修改与备注'));
  expect(screen.getByText('dev.example.test')).toBeVisible();
  expect(screen.getByText('将替换整域读写授权。')).toBeVisible();
  fireEvent.click(screen.getByText('保存授权'));
  fireEvent.click(within(await screen.findByRole('dialog')).getByText('取消'));
  expect(writes).toEqual([]);
  fireEvent.click(screen.getByText('保存授权'));
  fireEvent.click(within(await screen.findByRole('dialog')).getByText('确认操作'));
  await screen.findByText('已限制子域');
  expect(writes[0]).toEqual({revision:'v1',restore_domain:false,rules:[{name:'dev',subtree:true,types:['A'],actions:['read','update']}]});
  fireEvent.click(screen.getByLabelText('移除规则 1'));
  expect(screen.getByText('保存授权')).toBeDisabled();
  fireEvent.click(screen.getByText('取消修改'));
  expect(screen.getByLabelText('主机名')).toHaveValue('dev');
  fireEvent.click(screen.getByText('撤销全部记录权限'));
  fireEvent.click(within(await screen.findByRole('dialog')).getByText('确认操作'));
  await screen.findByText('已禁止访问');
  expect(writes[1]).toEqual({revision:'v2',restore_domain:false,rules:[]});
  fireEvent.click(screen.getByLabelText('刷新授权'));
  await waitFor(()=>expect(screen.getByText('已禁止访问')).toBeVisible());
  fireEvent.click(screen.getByText('解除子域限制'));
  fireEvent.click(within(await screen.findByRole('dialog')).getByText('确认操作'));
  await screen.findByText('整域读写');
  expect(writes[2]).toEqual({revision:'v3',restore_domain:true,rules:[]});
});

it('跨账户切换同名域名时丢弃草稿，外部账户没有权限上限时不显示生效动作',async()=>{
  const {requests,writes}=openEditor();
  fireEvent.click(await screen.findByText('添加规则'));
  fireEvent.change(screen.getByLabelText('主机名'),{target:{value:'*.dev'}});
  expect(screen.getByRole('option',{name:'此主机及所有下级'})).toBeDisabled();
  fireEvent.change(screen.getByLabelText('域名与账户'),{target:{value:'zone-two'}});
  expect(await screen.findByText(/缺少读取权限/)).toHaveClass('grant-warning');
  expect(requests).toContain('/users/member/record-grants/zone-two');
  expect(screen.queryByDisplayValue('*.dev')).toBeNull();
  expect(writes).toEqual([]);
});

it('普通用户不会请求授权配置',async()=>{
  const {requests}=openEditor('restricted');
  await screen.findByText('子域授权仅限管理员会话');
  expect(requests).toEqual(['/auth/me']);
});

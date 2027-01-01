import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {MemoryRouter,Route,Routes} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {ObjectsPage} from './objects';

const name='华东站点';
const zones=['east','west'].map(region=>({
  id:'zone-'+region,name:'gateway.'+'w'.repeat(52)+'.example.test',provider:'cloudflare',
  account_id:'account-'+region,provider_domain_id:'provider-zone-'+region,
}));
const certificate={id:'certA',name,kind:'certificates',active:true,version:2,data:{
  status:'issued',account_id:'issuer',domains:['www.example.test','*.example.test'],
}};
const callback='https://dns.example.test/webhooks/qq/'+'a'.repeat(32);

function mount(kind:string,rows:object[]){
  const writes:{path:string;method:string;body:Record<string,unknown>}[]=[];
  const datasets:Record<string,object[]>={
    '/domains':zones,
    '/objects/issuer_accounts':[{id:'issuer',name:'测试签发账户',kind:'issuer_accounts',data:{provider:'test'}}],
    '/objects/monitors':['east','west'].map(region=>({id:region,name:'主站'.repeat(32)+region,kind:'monitors',data:{}})),
    ['/objects/'+kind]:rows,
  };
  vi.stubGlobal('fetch',async(input:string,init:RequestInit)=>{
    const path=new URL(input,'https://fixture.test').pathname.replace('/api/v1','');
    if(!init.method||init.method==='GET'){
      const items=datasets[path]??[];
      return Response.json({items,pagination:{total:items.length}});
    }
    writes.push({path,method:init.method,body:JSON.parse(String(init.body))});
    if(path.endsWith('/actions/bind'))return Response.json({url:callback,until:'2030-03-05T11:43:00Z'});
    return Response.json({message:'保存失败，请核对输入'},{status:422});
  });
  const client=new QueryClient({defaultOptions:{queries:{retry:false},mutations:{retry:false}}});
  render(<QueryClientProvider client={client}>
    <MemoryRouter initialEntries={['/objects/'+kind]}>
      <Routes><Route path="/objects/:kind" element={<ObjectsPage/>}/></Routes>
    </MemoryRouter>
  </QueryClientProvider>);
  return writes;
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('保留逐行输入、空行和尾部换行，仅在提交副本中清理证书域名',async()=>{
  const writes=mount('certificates',[]);
  fireEvent.click(screen.getByRole('button',{name:'新增证书'}));
  const dialog=within(await screen.findByRole('dialog'));
  fireEvent.change(dialog.getByRole('textbox',{name:'名称'}),{target:{value:name}});
  await dialog.findByRole('option',{name:/测试签发账户/});
  fireEvent.change(dialog.getByRole('combobox',{name:'签发账户'}),{target:{value:'issuer'}});
  const field=dialog.getByRole('textbox',{name:'证书域名'});
  const raw='  one.example.test  \n\n two.example.test  \n';
  for(const value of ['one.example.test','one.example.test\n','one.example.test\nt',raw]){
    fireEvent.change(field,{target:{value}});
    expect(field).toHaveValue(value);
  }
  fireEvent.click(dialog.getByRole('button',{name:'保存配置'}));
  expect(await dialog.findByRole('alert')).toHaveTextContent('保存失败');
  expect(writes).toHaveLength(1);
  expect(writes[0].body).toMatchObject({data:{domains:['one.example.test','two.example.test']}});
  expect(field).toHaveValue(raw);
  fireEvent.change(field,{target:{value:'  \n  '}});
  fireEvent.click(dialog.getByRole('button',{name:'保存配置'}));
  expect(await dialog.findByRole('alert')).toHaveTextContent('请填写至少一个证书域名');
  expect(writes).toHaveLength(1);
});

it('四个订单操作均有文字，吊销时展示证书身份并准确命名提交按钮',async()=>{
  const writes=mount('certificates',[certificate]);
  for(const label of ['申请','续签','取消','吊销']){
    const action=await screen.findByRole('button',{name:label+' '+name});
    expect(action).toHaveTextContent(label);
    if(label==='吊销')fireEvent.click(action);
  }
  const dialog=within(await screen.findByRole('dialog'));
  expect(dialog.getByRole('button',{name:'确认吊销'})).toBeVisible();
  expect(dialog.queryByText('确认删除')).toBeNull();
  expect(dialog.getByText(/certA/)).toHaveTextContent(name);
  fireEvent.click(dialog.getByRole('button',{name:'取消'}));
  expect(writes).toHaveLength(0);
});

it('下载证书时显示目标名称、域名和 ID，改为 PFX 仍可核对',async()=>{
  mount('certificates',[certificate]);
  fireEvent.click(await screen.findByRole('button',{name:'下载 '+name}));
  const dialog=await screen.findByRole('dialog');
  fireEvent.change(within(dialog).getByRole('combobox',{name:'文件格式'}),{target:{value:'pfx'}});
  expect(within(dialog).getByLabelText('PFX 密码')).toBeVisible();
  for(const text of [name,certificate.id,...certificate.data.domains])expect(dialog).toHaveTextContent(text);
});

it('分类仅有一个名称，展示建议项的实际值，改名时同步两个字段',async()=>{
  const writes=mount('categories',[{
    id:'c1',kind:'categories',name:'历史内部名',version:7,active:true,data:{name:'销售',remark:'旧备注'},
  }]);
  fireEvent.click(await screen.findByRole('button',{name:'编辑 销售'}));
  const dialog=within(await screen.findByRole('dialog'));
  expect(dialog.getAllByRole('textbox')).toHaveLength(1);
  const input=dialog.getByRole('textbox',{name:'分类名称'});
  expect(input).toHaveValue('销售');
  fireEvent.click(dialog.getByRole('checkbox',{name:'启用此配置'}));
  const save=dialog.getByRole('button',{name:'保存配置'});
  fireEvent.click(save);
  await dialog.findByRole('alert');
  expect(writes[0].body).toMatchObject({name:'历史内部名',active:false,version:7,data:{name:'销售',remark:'旧备注'}});
  fireEvent.change(input,{target:{value:'运营'}});
  fireEvent.click(save);
  await waitFor(()=>expect(writes).toHaveLength(2));
  expect(writes[1].body).toMatchObject({name:'运营',data:{name:'运营',remark:'旧备注'}});
});

it('管理域名切换后回显平台账户及区域，同名选项可区分',async()=>{
  mount('delegations',[]);
  fireEvent.click(screen.getByRole('button',{name:'新增DNS 委托'}));
  const form=within(await screen.findByRole('dialog'));
  const select=form.getByRole('combobox',{name:'管理域名'});
  await waitFor(()=>expect(within(select).getAllByRole('option')).toHaveLength(3));
  for(const zone of zones){
    fireEvent.change(select,{target:{value:zone.id}});
    const selected=select.closest('.field')?.querySelector('.field-selection');
    for(const text of [zone.name,zone.provider,zone.account_id,zone.provider_domain_id])expect(selected).toHaveTextContent(text);
  }
});

it('关联监控多选能同时核对不同的名称尾缀和标识',async()=>{
  mount('monitors',['east','west'].map(id=>({id,kind:'monitors',name:'主站'.repeat(32)+id,data:{}})));
  fireEvent.click(screen.getByRole('button',{name:'新增监控容灾'}));
  const dialog=within(await screen.findByRole('dialog'));
  fireEvent.change(dialog.getByRole('combobox',{name:'容灾策略'}),{target:{value:'conditional'}});
  const list=dialog.getByRole('listbox',{name:'关联监控'});
  const options=await within(list).findAllByRole('option');
  expect(options).toHaveLength(2);
  options.forEach(option=>{(option as HTMLOptionElement).selected=true;});
  fireEvent.change(list);
  const preview=list.closest('.field')?.querySelector('.field-selection');
  expect(preview).toHaveTextContent('主站east');
  expect(preview).toHaveTextContent('主站west');
});

it('QQ 绑定使用专用标题、回调地址和截止时间，不将地址当作执行时间',async()=>{
  mount('notification_channels',[{id:'qq',name,kind:'notification_channels',data:{provider:'qq'}}]);
  fireEvent.click(await screen.findByRole('button',{name:'开启 QQ 绑定 '+name}));
  fireEvent.click(await screen.findByRole('button',{name:'确认开启 QQ 绑定'}));
  const dialog=await screen.findByRole('dialog',{name:'QQ 回调与绑定'});
  expect(dialog).toHaveTextContent(callback);
  expect(dialog.querySelector('time')).toHaveAttribute('datetime','2030-03-05T11:43:00Z');
  expect(dialog).not.toHaveTextContent('未来执行时间');
});

it('单项勾选显示半选，点击全选及取消全选同步更新批量栏',async()=>{
  vi.spyOn(window,'scrollBy').mockImplementation(()=>{});
  mount('certificates',[certificate,{...certificate,id:'certB',name:'华南站点'}]);
  const all=await screen.findByRole('checkbox',{name:'选择当前页全部配置'});
  fireEvent.click(screen.getByRole('checkbox',{name:'选择配置 '+name}));
  expect(all).toBePartiallyChecked();
  expect(screen.getByText('已选 1 项')).toBeVisible();
  fireEvent.click(all);
  expect(all).toBeChecked();
  expect(all).not.toBePartiallyChecked();
  expect(screen.getByText('已选 2 项')).toBeVisible();
  fireEvent.click(all);
  expect(screen.queryByRole('button',{name:'执行所选操作'})).toBeNull();
});

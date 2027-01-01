import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {SecurityPage,TokensPage,UsersPage} from './admin';

function mount(Page:typeof UsersPage,respond:(path:string,options:RequestInit)=>Response){
  vi.stubGlobal('fetch',async(input:string,options:RequestInit)=>respond(input.replace('/api/v1',''),options));
  const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
  render(<QueryClientProvider client={client}><MemoryRouter><Page/></MemoryRouter></QueryClientProvider>);
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

async function openGrants(accounts:string[]){
  const writes:unknown[]=[];
  const member={id:'member',username:'member-'+'W'.repeat(64),role:'restricted',enabled:true};
  mount(UsersPage,(path,options)=>{
    if(path==='/users')return Response.json({items:[member]});
    if(path==='/domains')return Response.json({items:accounts.map(account_id=>({id:'zone-'+account_id,account_id,provider:'cloudflare',name:'example.test'}))});
    if(path==='/users/member/grants'){
      if(options.method==='PUT')writes.push(JSON.parse(String(options.body)));
      return Response.json({items:[]});
    }
    throw new Error(path);
  });
  fireEvent.click(await screen.findByRole('button',{name:'域名授权 '+member.username}));
  const dialog=await screen.findByRole('dialog',{name:'域名授权'});
  expect(dialog).toHaveTextContent(member.username);
  return {dialog,writes};
}

it('没有域名时提供前往域名列表的入口并隐藏授权保存操作',async()=>{
  const {dialog,writes}=await openGrants([]);
  expect(await within(dialog).findByRole('link',{name:'前往域名列表'})).toHaveAttribute('href','/domains');
  expect(within(dialog).queryByRole('table')).not.toBeInTheDocument();
  expect(within(dialog).queryByRole('button',{name:'保存授权'})).not.toBeInTheDocument();
  fireEvent.click(within(dialog).getByRole('button',{name:'取消'}));
  expect(writes).toEqual([]);
});

it('同名域名按账户区分，只保存指定域名的读写权限',async()=>{
  const {dialog,writes}=await openGrants(['first','second']);
  const form=within(dialog);
  fireEvent.click(await form.findByRole('checkbox',{name:/写入 .*second/}));
  expect(form.getByRole('checkbox',{name:/读取 .*second/})).toBeChecked();
  expect(form.getByRole('checkbox',{name:/读取 .*first/})).not.toBeChecked();
  fireEvent.click(form.getByRole('button',{name:'保存授权'}));
  await waitFor(()=>expect(writes).toEqual([{items:[{domain_id:'zone-second',permissions:['dns:read','dns:write']}]}]));
});

it('显示偏好、更新密码和动态口令失败时各自显示错误并保留输入',async()=>{
  const failures:Record<string,string>={
    '/auth/preferences':'偏好未保存',
    '/auth/password':'原密码不正确',
    '/auth/totp/enroll':'动态口令暂时不可用',
  };
  mount(SecurityPage,path=>Response.json({message:failures[path]},{status:400}));
  fireEvent.change(screen.getByLabelText('当前密码'),{target:{value:'test-input'}});
  fireEvent.change(screen.getByLabelText('新密码'),{target:{value:'new-test-input'}});
  for(const [button,path] of [['保存显示偏好','/auth/preferences'],['更新密码','/auth/password'],['开启动态口令','/auth/totp/enroll']]){
    const action=screen.getByRole('button',{name:button});
    fireEvent.click(action);
    const alert=await within(action.closest('section')!).findByRole('alert');
    expect(alert).toHaveTextContent(failures[path]);
    expect(alert).toHaveFocus();
  }
  expect(screen.getByLabelText('新密码')).toHaveValue('new-test-input');
  expect(screen.getByLabelText('验证当前密码')).toHaveValue('test-input');
});

it('创建凭据后聚焦一次性保存提示，关闭后再次创建不会显示上次的值',async()=>{
  mount(TokensPage,(_,options)=>Response.json(options.method==='POST'?{token:'local-fixture-only'}:{items:[]}));
  const open=screen.getByRole('button',{name:'创建凭据'});
  fireEvent.click(open);
  const dialog=await screen.findByRole('dialog');
  fireEvent.change(within(dialog).getByLabelText('名称'),{target:{value:'测试'}});
  fireEvent.click(within(dialog).getByRole('button',{name:'创建凭据'}));
  expect(await within(dialog).findByRole('heading',{name:'请立即保存密钥'})).toHaveFocus();
  expect(within(dialog).getByText('local-fixture-only')).toBeVisible();
  fireEvent.click(within(dialog).getByRole('button',{name:'关闭面板'}));
  await waitFor(()=>expect(dialog).not.toBeInTheDocument());
  fireEvent.click(open);
  expect(await screen.findByLabelText('名称')).toHaveValue('');
  expect(screen.queryByText('local-fixture-only')).not.toBeInTheDocument();
});

it('撤销凭据的确认操作使用明确文案，取消时不发起删除请求',async()=>{
  const requests:string[]=[];
  mount(TokensPage,(_,options)=>{
    requests.push(options.method??'GET');
    return Response.json({items:[{id:'test',name:'演示凭据',scopes:['dns:read']}]});
  });
  fireEvent.click(await screen.findByRole('button',{name:'撤销'}));
  const dialog=await screen.findByRole('dialog',{name:'撤销 API 凭据'});
  expect(dialog).toHaveTextContent('演示凭据');
  expect(within(dialog).getByRole('button',{name:'确认撤销'})).toBeVisible();
  fireEvent.click(within(dialog).getByRole('button',{name:'取消'}));
  expect(requests).toEqual(['GET']);
});

import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import IdentitySources from './identity-sources';
import FederatedLogin from '../components/federated-login';

function display(view:React.ReactNode){
 const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
 render(<QueryClientProvider client={client}><MemoryRouter>{view}</MemoryRouter></QueryClientProvider>);
 return client;
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('组映射在选框外完整显示长域名、平台及账户，并随选择切换',async()=>{
 const name='north-america-customer-gateway-001-west-backup-edge-12.regional-service-production.example.test';
 const domains=[
  {id:'one',name,provider:'cloudflare',account_id:'tenant-001'},
  {id:'two',name,provider:'cloudflare',account_id:'tenant-002'},
  {id:'three',name,provider:'dnspod',account_id:'tenant-003'},
 ];
 const source={kind:'oidc',version:1,enabled:true,endpoint:'https://issuer.example.test',account:'console',bindings:[],mappings:[{group:'ops',domain_id:'one',write:false}]};
 vi.stubGlobal('fetch',async (path:string)=>Response.json(path.endsWith('/domains')?{items:domains}:{items:[source],callback:'https://console.example.test/callback'}));
 display(<IdentitySources/>);
 fireEvent.click(await screen.findByRole('button',{name:'编辑 OIDC'}));
 const mapping=within(await screen.findByRole('group',{name:'映射 1'}));
 const select=mapping.getByRole('combobox',{name:'域名与平台账户'});
 for(const domain of domains){
  if(domain.id!=='one')fireEvent.change(select,{target:{value:domain.id}});
  const summary=await mapping.findByText(`${name} · ${domain.provider} · ${domain.account_id}`,{selector:':not(option)'});
  expect(summary).toBeVisible();
  expect(select).toHaveValue(domain.id);
 }
 fireEvent.change(select,{target:{value:''}});
 expect(mapping.queryByText(/tenant-/,{selector:':not(option)'})).toBeNull();
});

it('为同名域选择独立平台账户，默认只读，停用后保留绑定和原有密钥',async()=>{
 const calls:{path:string;payload:Record<string,unknown>}[]=[];
 const items=[{kind:'oidc',version:1,enabled:true,endpoint:'https://issuer.example.test',account:'console',bindings:[{id:'person',username:'external-one',valid_until:'2026-02-01T10:00:00Z'}],mappings:[]}];
 vi.stubGlobal('fetch',async (path:string,opts:RequestInit)=>{
  if(path==='/api/v1/domains')return Response.json({items:['one','two'].map(id=>({id,name:'same.example.test',provider:'mock',account_id:'account-'+id}))});
  if(path==='/api/v1/identity-sources')return Response.json({items,callback:'https://console.example.test/api/v1/auth/login/oidc/callback'});
  const payload=JSON.parse(String(opts.body));calls.push({path,payload});
  Object.assign(items[0],payload,{version:items[0].version+1});return Response.json({ok:true});
 });
 display(<IdentitySources/>);
 fireEvent.click(await screen.findByRole('button',{name:'编辑 OIDC'}));
 const drawer=await screen.findByRole('dialog');const edit=within(drawer);
 expect(edit.getByLabelText('发行者地址')).toBeDisabled();
 expect(edit.getByLabelText('客户端密钥')).toHaveValue('');
 fireEvent.click(edit.getByRole('button',{name:'添加映射'}));
 fireEvent.change(edit.getByLabelText('组名'),{target:{value:'ops'}});
 const option=await edit.findByRole('option',{name:/account-two/});
 fireEvent.change(edit.getByLabelText('域名与平台账户'),{target:{value:option.getAttribute('value')}});
 expect(edit.getByLabelText(/允许写入/)).not.toBeChecked();
 fireEvent.click(edit.getByRole('button',{name:'保存配置'}));
 await waitFor(()=>expect(calls).toHaveLength(1));
 expect(calls[0].path).toBe('/api/v1/identity-sources/oidc');
 expect(calls[0].payload).toMatchObject({version:1,enabled:true,mappings:[{domain_id:'two',group:'ops',write:false}]});
 expect(calls[0].payload).not.toHaveProperty('secret');
 expect(calls[0].payload).not.toHaveProperty('bindings');
 await screen.findByText(/1 条组映射/);
 fireEvent.click(screen.getByRole('button',{name:'停用 OIDC'}));
 expect(screen.getByRole('dialog')).toHaveTextContent('所有会话和令牌将失效');
 fireEvent.click(screen.getByRole('button',{name:'确认操作'}));
 await waitFor(()=>expect(calls).toHaveLength(2));
 expect(calls[1].payload).toMatchObject({version:2,enabled:false});
 expect(calls[1].payload).not.toHaveProperty('secret');
 expect(await screen.findByText('已停用')).toBeVisible();
 expect(screen.getByText('external-one')).toBeVisible();
});

it('绑定 LDAP 稳定对象而非本地账户，并在冲突时保留输入',async()=>{
 const calls:unknown[]=[];
 vi.stubGlobal('fetch',async (path:string,opts:RequestInit)=>{
  if(path.endsWith('/ldap/bindings')){calls.push(JSON.parse(String(opts.body)));return Response.json({message:'主体重复'},{status:409});}
  return Response.json({items:[{kind:'ldap',version:4,enabled:false,endpoint:'ldaps://directory.example.test',directory:'ad',bindings:[],mappings:[]}],callback:'https://console.example.test/callback'});
 });
 display(<IdentitySources/>);
 fireEvent.click(await screen.findByRole('button',{name:'绑定账户'}));
 const form=within(await screen.findByRole('dialog'));
 const subject='a440fdcc-4a3d-4414-be55-3448b05af189';
 fireEvent.change(form.getByLabelText('新账户名称'),{target:{value:'directory-one'}});
 fireEvent.change(form.getByLabelText(/objectGUID/),{target:{value:subject}});
 fireEvent.click(form.getByRole('button',{name:'创建绑定'}));
 expect(await form.findByText('主体重复')).toBeVisible();
 expect(form.getByLabelText(/objectGUID/)).toHaveValue(subject);
 expect(calls).toEqual([{username:'directory-one',subject,version:4}]);
});

it('LDAP 登录失败后清空目录口令并刷新验证码，不缓存提交内容',async()=>{
 let captchaCount=0;
 const calls:unknown[]=[];
 vi.stubGlobal('fetch',async (path:string,opts:RequestInit)=>{
  if(path.endsWith('/federation'))return Response.json({oidc:false,ldap:true,captcha:true});
  if(path.endsWith('/captcha'))return Response.json({token:'digit-'+(++captchaCount),image:'data:image/png;base64,AA=='});
  calls.push(JSON.parse(String(opts.body)));return Response.json({message:'目录登录失败'},{status:401});
 });
 const client=display(<FederatedLogin/>);
 fireEvent.click(await screen.findByRole('button',{name:'LDAP 登录'}));
 expect(screen.queryByText('OIDC 登录')).toBeNull();
 const form=within(await screen.findByRole('dialog'));
 await form.findByAltText('验证码');
 const credential=crypto.randomUUID();
 fireEvent.change(form.getByLabelText('目录用户名'),{target:{value:'local-fixture'}});
 fireEvent.change(form.getByLabelText('目录密码'),{target:{value:credential}});
 fireEvent.change(form.getByLabelText('目录验证码'),{target:{value:'11223'}});
 fireEvent.click(form.getByRole('button',{name:'登录目录'}));
 expect(await form.findByText('目录登录失败')).toBeVisible();
 expect(form.getByLabelText('目录密码')).toHaveValue('');
 expect(calls).toEqual([{username:'local-fixture','password':credential,captcha_answer:'11223',captcha_token:'digit-1'}]);
 expect(captchaCount).toBe(2);
 expect(JSON.stringify(client.getQueriesData({}))).not.toContain(credential);
});

it('拒绝非 HTTPS 授权地址并保留本地登录通道',async()=>{
 vi.stubGlobal('fetch',async (path:string)=>Response.json(path.endsWith('/federation')?{oidc:true,ldap:false}:{url:'http://issuer.example.test/start'}));
 display(<><button>本地登录</button><FederatedLogin/></>);
 fireEvent.click(await screen.findByRole('button',{name:'OIDC 登录'}));
 expect(await screen.findByRole('alert')).toHaveTextContent('身份源地址无效');
 expect(screen.getByText('本地登录')).toBeEnabled();
 expect(screen.queryByText('LDAP 登录')).toBeNull();
});

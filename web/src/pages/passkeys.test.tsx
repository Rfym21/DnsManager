import {cleanup,fireEvent,render,screen,waitFor} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthProvider} from '../lib/context';
import {setSession} from '../lib/api';
import {AuthPage} from './auth';
import PasskeysPage from './passkeys';

class CredentialFixture {
 static parseRequestOptionsFromJSON=vi.fn((data:unknown)=>data);
 static parseCreationOptionsFromJSON=vi.fn((data:unknown)=>data);
 toJSON(){return {type:'public-key',rawId:'opaque',id:'opaque',response:{clientDataJSON:'encoded'}};}
}

function mount(page:'login'|'management',options:{enabled?:boolean;captcha?:boolean;cancel?:boolean;install?:boolean}={}){
 const enabled=options.enabled!==false;
 const session={user:{id:'user',username:'member',role:'restricted',enabled:true,totp_enabled:true},csrf_token:'session-csrf'};
 const key={id:'phone',name:'手机',active:true,created_at:'2026-12-01T00:00:00Z'};
 let registered=!enabled;
 const writes:{path:string;body:Record<string,unknown>;csrf:string|null}[]=[];
 const challenge={challenge_id:'single-use',publicKey:{challenge:'encoded'}};
 const get=vi.fn(async()=>{if(options.cancel)throw new DOMException('cancel','NotAllowedError');return new CredentialFixture();});
 const create=vi.fn(async()=>new CredentialFixture());
 vi.stubGlobal('isSecureContext',true);
 vi.stubGlobal('PublicKeyCredential',CredentialFixture);
 Object.defineProperty(navigator,'credentials',{configurable:true,value:{get,create}});
 vi.stubGlobal('fetch',async(input:string,init:RequestInit)=>{
  const path=input.replace('/api/v1','');
  const json=(data:unknown,status=200)=>new Response(JSON.stringify(data),{status});
  if(init.method==='POST')writes.push({path,body:JSON.parse(String(init.body)),csrf:new Headers(init.headers).get('X-CSRF-Token')});
  switch(path){
   case '/auth/me':return page==='login'?json({},401):json(session);
   case '/setup':return json({installed:!options.install,login_captcha:!!options.captcha});
   case '/auth/captcha':return json({token:'captcha-ticket',image:'data:image/png;base64,AA'});
   case '/auth/login/federation':return json({oidc:true,ldap:false});
   case '/auth/login/passkey':return json({enabled});
   case '/auth/login/passkey/begin':case '/passkeys/register/begin':return json(challenge);
   case '/auth/login/passkey/finish':return json(session);
   case '/passkeys/register/finish':registered=true;return json(key,201);
   case '/passkeys':return json({enabled,items:registered?[key]:[]});
   case '/passkeys/phone/revoke':registered=false;return json({ok:true});
   default:return json({},404);
  }
 });
 const client=new QueryClient({defaultOptions:{queries:{retry:false,staleTime:Infinity}}});
 render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/login']}><AuthProvider>
  {page==='login'?<AuthPage/>:<PasskeysPage/>}
 </AuthProvider></MemoryRouter></QueryClientProvider>);
 return {writes,get,create,challenge};
}

afterEach(()=>{
 cleanup();setSession(null);vi.clearAllMocks();vi.unstubAllGlobals();Reflect.deleteProperty(navigator,'credentials');
});

it('passes only the captcha to the passkey challenge, and TOTP to the signed assertion',async()=>{
 const {writes,get,challenge}=mount('login',{captcha:true});
 expect(await screen.findByRole('button',{name:'OIDC 登录'})).toBeVisible();
 fireEvent.change(screen.getByLabelText('密码'),{target:{value:'not-submitted'}});
 fireEvent.click(await screen.findByRole('button',{name:'使用通行密钥'}));
 expect(screen.queryByLabelText('密码')).not.toBeInTheDocument();
 expect(screen.queryByRole('button',{name:'OIDC 登录'})).not.toBeInTheDocument();
 fireEvent.change(screen.getByLabelText('动态口令'),{target:{value:'123456'}});
 fireEvent.change(screen.getByLabelText('验证码'),{target:{value:'54321'}});
 fireEvent.click(screen.getByRole('button',{name:'验证通行密钥'}));
 await waitFor(()=>expect(writes).toHaveLength(2));
 expect(writes[0]).toMatchObject({path:'/auth/login/passkey/begin',body:{captcha_token:'captcha-ticket',captcha_answer:'54321'}});
 expect(get).toHaveBeenCalledWith({publicKey:challenge.publicKey});
 expect(writes[1]).toMatchObject({path:'/auth/login/passkey/finish',body:{challenge_id:challenge.challenge_id,credential:new CredentialFixture().toJSON(),code:'123456'}});
 expect(JSON.stringify(writes)).not.toContain('not-submitted');
});

it('retains local login after authenticator cancellation without submitting an assertion',async()=>{
 const {writes}=mount('login',{cancel:true});
 fireEvent.click(await screen.findByRole('button',{name:'使用通行密钥'}));
 fireEvent.click(screen.getByRole('button',{name:'验证通行密钥'}));
 expect(await screen.findByRole('alert')).toHaveTextContent('设备验证已取消');
 expect(writes).toHaveLength(1);
 fireEvent.click(screen.getByRole('button',{name:'返回用户名与密码'}));
 expect(screen.getByLabelText('密码')).toHaveValue('');
 expect(screen.getByRole('button',{name:'登录'})).toBeEnabled();
});

it('keeps installation separate from all optional login methods',async()=>{
 mount('login',{install:true});
 expect(await screen.findByRole('button',{name:'创建实例'})).toBeEnabled();
 expect(screen.queryByRole('button',{name:'使用通行密钥'})).not.toBeInTheDocument();
 expect(screen.queryByRole('button',{name:'OIDC 登录'})).not.toBeInTheDocument();
});

it('requires new local proof for registration and revocation and refreshes the device list',async()=>{
 const {writes,create,challenge}=mount('management');
 fireEvent.click(await screen.findByRole('button',{name:'添加通行密钥'}));
 fireEvent.change(screen.getByLabelText('设备名称'),{target:{value:'手机'}});
 fireEvent.change(screen.getByLabelText('当前密码'),{target:{value:'local-proof'}});
 fireEvent.change(await screen.findByLabelText('动态口令'),{target:{value:'123456'}});
 fireEvent.click(screen.getByRole('button',{name:'验证并添加'}));
 const revoke=await screen.findByRole('button',{name:'撤销 手机'});
 expect(create).toHaveBeenCalledWith({publicKey:challenge.publicKey});
 expect(writes[0]).toEqual({path:'/passkeys/register/begin',csrf:'session-csrf',body:{name:'手机',current_password:'local-proof',code:'123456'}});
 expect(writes[1].body).toEqual({challenge_id:challenge.challenge_id,credential:new CredentialFixture().toJSON()});
 fireEvent.click(revoke);
 expect(screen.getByLabelText('当前密码')).toHaveValue('');
 fireEvent.change(screen.getByLabelText('当前密码'),{target:{value:'fresh-proof'}});
 fireEvent.change(screen.getByLabelText('动态口令'),{target:{value:'654321'}});
 fireEvent.click(screen.getByRole('button',{name:'确认撤销'}));
 await waitFor(()=>expect(screen.queryByRole('button',{name:'撤销 手机'})).not.toBeInTheDocument());
 expect(writes[2]).toEqual({path:'/passkeys/phone/revoke',csrf:'session-csrf',body:{current_password:'fresh-proof',code:'654321'}});
});

it('keeps device revocation available when the login service is disabled',async()=>{
 mount('management',{enabled:false});
 expect(await screen.findByRole('button',{name:'撤销 手机'})).toBeEnabled();
 expect(screen.queryByRole('button',{name:'添加通行密钥'})).not.toBeInTheDocument();
});

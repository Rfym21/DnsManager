import {useState} from 'react';
import {useQuery} from '@tanstack/react-query';
import {Fingerprint,ShieldCheck} from 'lucide-react';
import {Navigate,useNavigate,useSearchParams} from 'react-router-dom';
import {api,apiOperation,APIError,errorMessage} from '../lib/api';
import {useAuth} from '../lib/context';
import type {Session} from '../lib/types';
import {Button,ErrorState,Field} from '../components/ui';
import {Brand} from '../components/brand';
import {ThemeToggle} from '../components/theme-toggle';
import {loginWithPasskey,supportsPasskeys} from '../lib/passkeys';
import FederatedLogin from '../components/federated-login';

function AuthHeader(){
 return <div className="auth-toolbar">
  <div className="brand"><Brand/></div>
  <ThemeToggle/>
 </div>;
}

export function AuthPage(){
 const {session,setSession}=useAuth();
 const navigate=useNavigate();
 const [params]=useSearchParams();
 const setup=useQuery({queryKey:['setup'],queryFn:({signal})=>api<{installed:boolean;setup_token_required:boolean;login_captcha?:boolean}>('/setup',{signal}),retry:1});
 const [totp,setTotp]=useState(false);
 const [passkey,setPasskey]=useState(false);
 const [pending,setPending]=useState(false);
 const [error,setError]=useState('');
 const [credentials,setCredentials]=useState({username:'',password:'',code:'',setup_token:'',captcha_answer:''});
 const installing=setup.data&&!setup.data.installed;
 const captcha=useQuery({queryKey:['login-captcha'],queryFn:()=>api<{token:string;image:string}>('/auth/captcha'),enabled:!!setup.data?.login_captcha&&!installing,staleTime:0,refetchOnWindowFocus:false});
 const passkeyStatus=useQuery({queryKey:['passkey-status'],queryFn:({signal})=>apiOperation('get_api_v1_auth_login_passkey',{params:{},signal}),enabled:!!setup.data?.installed&&supportsPasskeys(),retry:false,staleTime:0});
 if(session)return <Navigate to={session.domain_id?'/domains/'+session.domain_id:'/'} replace/>;
 function changeMethod(usePasskey:boolean){
  setTotp(false);setError('');setPasskey(usePasskey);
  setCredentials(c=>({...c,password:'',code:''}));
 }
 function refreshCaptcha(){
  void captcha.refetch();
  setCredentials(c=>({...c,captcha_answer:''}));
 }
 async function submit(event:React.FormEvent){
  event.preventDefault();if(pending)return;
  setPending(true);setError('');
  const validation={captcha_token:captcha.data?.token,captcha_answer:credentials.captcha_answer};
  try{
   const result=passkey&&!installing?await loginWithPasskey(validation,credentials.code):await api<Session>(installing?'/setup':'/auth/login',{method:'POST',json:installing?
    {username:credentials.username,password:credentials.password,setup_token:credentials.setup_token}:
    {username:credentials.username,password:credentials.password,code:credentials.code,...validation}});
   setSession(result);
   const returnTo=params.get('return');
   navigate(result.domain_id?'/domains/'+result.domain_id:returnTo?.startsWith('/')&&!returnTo.startsWith('//')&&!returnTo.includes('\\')?returnTo:'/',{replace:true});
  }catch(error){
   if(setup.data?.login_captcha)refreshCaptcha();
   if(error instanceof APIError&&error.code==='rate_limited')changeMethod(false);
   if(error instanceof APIError&&error.code==='totp_required'){
    setTotp(true);
    setError(passkey?'此账户已开启动态口令，请输入后重新验证设备。':'');
   }else setError(errorMessage(error));
  }finally{setPending(false);}
 }
 return <main className="auth-page"><div className="auth-card card">
  <AuthHeader/>
  <h1>{installing?'创建你的管理实例':passkey?'通行密钥登录':totp?'验证动态口令':'欢迎回来'}</h1>
  <p>{installing?'创建第一个管理员，开始集中管理域名与自动化。':passkey?'使用已注册设备的指纹、面容或 PIN 登录。':totp?'输入验证器中当前显示的 6 位动态口令。':'登录你的 DNS 管理控制台。'}</p>
  {setup.isError?<ErrorState error={setup.error} retry={()=>setup.refetch()}/>:<form onSubmit={submit}>
   {!totp&&!passkey&&<>
    <Field label="用户名"><input autoComplete="username" required minLength={2} value={credentials.username} onChange={e=>setCredentials({...credentials,username:e.target.value})}/></Field>
    <Field label="密码" help={installing?'至少 12 个字符，最多 72 字节。':undefined}><input type="password" autoComplete={installing?'new-password':'current-password'} required minLength={installing?12:undefined} value={credentials.password} onChange={e=>setCredentials({...credentials,password:e.target.value})}/></Field>
   </>}
   {(totp||passkey)&&<Field label="动态口令" help={passkey&&!totp?'仅在账户已开启动态口令时填写。':undefined}><input autoFocus inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} required={totp} value={credentials.code} onChange={e=>setCredentials({...credentials,code:e.target.value})}/></Field>}
   {!installing&&setup.data?.login_captcha&&<Field label="验证码" help="输入图片中的5位数字，可点击刷新。">
    <div className="captcha-row"><input aria-label="验证码" required autoComplete="off" inputMode="numeric" pattern="[0-9]{5}" maxLength={5} value={credentials.captcha_answer} onChange={e=>setCredentials({...credentials,captcha_answer:e.target.value})}/>
     <button className="captcha-refresh" type="button" aria-label="刷新验证码" disabled={pending} onClick={refreshCaptcha}>{captcha.data&&<img width={180} height={56} alt="登录验证码图片" src={captcha.data.image}/>}</button>
    </div>
    {captcha.error&&<ErrorState inline error={captcha.error} retry={refreshCaptcha}/>}
   </Field>}
   {installing&&setup.data?.setup_token_required&&<Field label="安装令牌" help="使用实例配置中指定的安装令牌。"><input type="password" required autoComplete="off" value={credentials.setup_token} onChange={e=>setCredentials({...credentials,setup_token:e.target.value})}/></Field>}
   {!!error&&<p className="field-error" role="alert">{error}</p>}
   <Button variant="primary" type="submit" pending={pending} disabled={setup.isPending||!!setup.data?.login_captcha&&!installing&&(!captcha.data||captcha.isFetching)}>
    {passkey?<Fingerprint size={16}/>:<ShieldCheck size={16}/>}{installing?'创建实例':passkey?'验证通行密钥':totp?'验证并登录':'登录'}
   </Button>
   {totp||passkey?<Button className="mt-2 w-full" variant="ghost" disabled={pending} onClick={()=>changeMethod(false)}>返回用户名与密码</Button>:
    setup.data?.installed&&passkeyStatus.data?.enabled&&<Button className="mt-2 w-full" disabled={pending} onClick={()=>changeMethod(true)}><Fingerprint size={16}/>使用通行密钥</Button>}
  </form>}
  {setup.data?.installed&&!setup.isError&&!totp&&!passkey&&!pending&&<FederatedLogin/>}
  <div className="auth-footer">自部署 · 域名、证书与自动化，一处管理</div>
 </div></main>;
}
export function DomainLoginPage(){const[params]=useSearchParams();const{setSession}=useAuth();const navigate=useNavigate();const[error,setError]=useState<unknown>();const[pending,setPending]=useState(false);async function exchange(){setPending(true);try{const result=await api<Session>('/auth/domain-login',{method:'POST',json:{token:params.get('token')??''}});setSession(result);navigate(`/domains/${result.domain_id}`,{replace:true});}catch(error){setError(error);}finally{setPending(false);}}return <main className="auth-page"><div className="auth-card card"><AuthHeader/><h1>域名授权登录</h1><p>兑换此链接进入已授权域名的解析管理。</p>{!!error&&<ErrorState error={error}/>}<Button variant="primary" pending={pending} onClick={exchange} disabled={!params.get('token')}>进入域名管理</Button></div></main>;}

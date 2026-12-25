import {useState,type FormEvent} from 'react';
import {useQuery} from '@tanstack/react-query';
import {useNavigate,useSearchParams} from 'react-router-dom';
import {Building2,KeyRound} from 'lucide-react';
import {api,errorMessage} from '../lib/api';
import {useAuth} from '../lib/context';
import type {Session} from '../lib/types';
import {Button,Drawer,ErrorState,Field} from './ui';

type LoginMethods={oidc:boolean;ldap:boolean;captcha:boolean};

export default function FederatedLogin(){
 const [params]=useSearchParams();
 const [directory,setDirectory]=useState(false);
 const [pending,setPending]=useState(false);
 const [failure,setFailure]=useState(params.get('federation')==='failed'?'OIDC 登录未完成，请检查身份绑定和组权限后重试。':'');
 const {data}=useQuery({queryKey:['federated-methods'],queryFn:({signal})=>api<LoginMethods>('/auth/login/federation',{signal}),retry:false,staleTime:0});
 async function redirect(){
  setPending(true);setFailure('');
  try{
   const {url}=await api<{url:string}>('/auth/login/oidc',{method:'POST',json:{}});
   const target=new URL(url);
   if(target.protocol!=='https:'||target.username||target.password)throw new Error('身份源地址无效');
   window.location.assign(target.href);
  }catch(error){setFailure(errorMessage(error));setPending(false);}
 }
 if(!data?.oidc&&!data?.ldap&&!failure)return null;
 return <div className="form-actions flex-wrap">
  {!!failure&&<p className="field-error w-full" role="alert">{failure}</p>}
  {data?.oidc&&<Button className="flex-1" pending={pending} onClick={redirect}><KeyRound size={16}/>OIDC 登录</Button>}
  {data?.ldap&&<Button className="flex-1" onClick={()=>setDirectory(true)}><Building2 size={16}/>LDAP 登录</Button>}
  {directory&&data?.ldap&&<DirectoryForm captchaRequired={data.captcha} close={()=>setDirectory(false)}/>}
 </div>;
}

function DirectoryForm({captchaRequired,close}:{captchaRequired:boolean;close:()=>void}){
 const {setSession}=useAuth();
 const navigate=useNavigate();
 const [pending,setPending]=useState(false);
 const [failure,setFailure]=useState('');
 const captcha=useQuery({queryKey:['ldap-captcha'],queryFn:({signal})=>api<{token:string;image:string}>('/auth/captcha',{signal}),enabled:captchaRequired,staleTime:0,gcTime:0});
 async function submit(event:FormEvent<HTMLFormElement>){
  event.preventDefault();
  const form=event.currentTarget;
  const fields=new FormData(form);
  setPending(true);setFailure('');
  try{
   const session=await api<Session>('/auth/login/ldap',{method:'POST',json:{username:fields.get('username'),'password':fields.get('credential'),captcha_token:captcha.data?.token,captcha_answer:fields.get('answer')??undefined}});
   setSession(session);navigate('/',{replace:true});
  }catch(error){
   form.reset();setFailure(errorMessage(error));if(captchaRequired)void captcha.refetch();
  }finally{setPending(false);}
 }
 return <Drawer open onClose={()=>{if(!pending)close();}} title="登录 LDAP 目录" description="使用目录账户验证身份。登录后仅可访问管理员映射的域名。">
  <form onSubmit={submit}>
   <Field label="目录用户名"><input name="username" required maxLength={255} autoComplete="username"/></Field>
   <Field label="目录密码"><input name="credential" type="password" autoComplete="current-password" required/></Field>
   {captchaRequired&&<Field label="验证码"><div className="captcha-row">
    <input name="answer" aria-label="目录验证码" inputMode="numeric" autoComplete="off" pattern="[0-9]{5}" maxLength={5} required/>
    <button className="captcha-refresh" type="button" aria-label="刷新目录验证码" onClick={()=>void captcha.refetch()}>{captcha.data&&<img width={180} height={56} alt="验证码" src={captcha.data.image}/>}</button>
   </div></Field>}
   {captcha.error&&<ErrorState inline error={captcha.error} retry={()=>void captcha.refetch()}/>}
   {failure&&<p className="field-error" role="alert">{failure}</p>}
   <div className="form-actions"><Button onClick={close} disabled={pending}>取消</Button><Button type="submit" variant="primary" pending={pending} disabled={captchaRequired&&(!captcha.data||captcha.isFetching)}>登录目录</Button></div>
  </form>
 </Drawer>;
}

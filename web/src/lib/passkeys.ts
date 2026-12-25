import {apiOperation} from './api';
import type {Session} from './types';
import type {RequestBody,Schemas} from '../generated/contracts';

export function supportsPasskeys(){
 return window.isSecureContext && typeof PublicKeyCredential!=='undefined' &&
  typeof PublicKeyCredential.parseRequestOptionsFromJSON==='function' &&
  typeof PublicKeyCredential.parseCreationOptionsFromJSON==='function' &&
  typeof PublicKeyCredential.prototype.toJSON==='function' &&
  !!navigator.credentials?.get && !!navigator.credentials?.create;
}

async function browserCredential(prompt:()=>Promise<Credential|null>){
 if(!supportsPasskeys())throw new Error('请使用支持通行密钥的新版浏览器，通过安全连接访问本站。');
 try{
  const credential=await prompt();
  if(!(credential instanceof PublicKeyCredential))throw new Error('未收到通行密钥，请重试。');
  return credential.toJSON();
 }catch(error){
  if(error instanceof DOMException){
   if(error.name==='InvalidStateError')throw new Error('此设备已经注册，请使用另一台设备。',{cause:error});
   if(error.name==='SecurityError')throw new Error('站点来源不匹配，请核对浏览器地址和站点配置。',{cause:error});
   throw new Error('设备验证已取消、超时或未找到可用的通行密钥。',{cause:error});
  }
  throw error;
 }
}

export async function loginWithPasskey(captcha:RequestBody<'post_api_v1_auth_login_passkey_begin'>,code:string):Promise<Session>{
 const challenge=await apiOperation('post_api_v1_auth_login_passkey_begin',{params:{},json:captcha});
 const credential=await browserCredential(()=>navigator.credentials.get({publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(challenge.publicKey)}));
 const result=await apiOperation('post_api_v1_auth_login_passkey_finish',{params:{},json:{challenge_id:challenge.challenge_id,credential:credential as Schemas['PasskeyAssertion'],code}});
 if(result.user.role==='domain')throw new Error('通行密钥不支持域名授权登录。');
 return {...result,user:{...result.user,preferences:result.user.preferences??undefined}};
}

export async function registerPasskey(name:string,proof:RequestBody<'post_api_v1_passkeys_id_revoke'>){
 const challenge=await apiOperation('post_api_v1_passkeys_register_begin',{params:{},json:{name,...proof}});
 const credential=await browserCredential(()=>navigator.credentials.create({publicKey:PublicKeyCredential.parseCreationOptionsFromJSON(challenge.publicKey)}));
 return apiOperation('post_api_v1_passkeys_register_finish',{params:{},json:{challenge_id:challenge.challenge_id,credential:credential as Schemas['PasskeyAttestation']}});
}

import {useId} from 'react';
import type {UseQueryResult} from '@tanstack/react-query';
import {RefreshCw} from 'lucide-react';
import {errorMessage} from '../lib/api';
import './login.css';

type LoginCaptchaProps={
 captcha:Pick<UseQueryResult<{image:string}>,'data'|'error'|'isFetching'|'isPending'>;
 pending:boolean;
 directory?:boolean;
 value:string;
 onChange:(value:string)=>void;
 onRefresh:()=>void;
};

export default function LoginCaptcha({captcha,pending,directory,value,onChange,onRefresh}:LoginCaptchaProps){
 const id=useId();
 const label=directory?'目录验证码':'验证码';
 const loading=captcha.isFetching||captcha.isPending;
 const failed=!loading&&(!!captcha.error||!captcha.data?.image);
 const action=loading?'正在加载'+label:(failed?'重试':'刷新')+label;
 return <div className="field captcha-field">
  <label className="field-label" htmlFor={id}>{label}</label>
  <div className="captcha-row">
   <input id={id} name={directory?'answer':undefined} aria-label={label} aria-describedby={id+'-help'} required autoComplete="off" inputMode="numeric" pattern="[0-9]{5}" maxLength={5} value={value} onChange={e=>onChange(e.target.value)}/>
   <button className="captcha-refresh" type="button" aria-label={action} aria-busy={loading} disabled={pending||loading} onClick={onRefresh}>
    {loading?'正在加载验证码':failed?<><RefreshCw size={16} aria-hidden="true"/>重试</>:<img width={180} height={56} alt={directory?'验证码':'登录验证码图片'} src={captcha.data?.image}/>}
   </button>
  </div>
  {failed?<span id={id+'-help'} className="field-error" role="alert">{captcha.error?errorMessage(captcha.error):'验证码加载失败，请重试。'}</span>:
   <span id={id+'-help'} className="field-help">输入图片中的 5 位数字，点击图片刷新。</span>}
 </div>;
}

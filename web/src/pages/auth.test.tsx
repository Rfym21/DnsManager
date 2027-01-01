import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthPage,DomainLoginPage} from './auth';

function display(mode:'login'|'install'|'domain'|'ldap'|'captcha',captcha?:()=>Promise<Response>){
 vi.stubGlobal('fetch',async(path:string,options:RequestInit)=>{
  if(options.method==='POST')return Response.json({message:'请确认登录信息并重试。',request_id:'fixture-request'},{status:400});
  if(path.endsWith('/setup'))return Response.json({installed:mode!=='install',setup_token_required:mode==='install',login_captcha:mode==='captcha'});
  if(path.endsWith('/federation'))return Response.json({ldap:mode==='ldap',captcha:true});
  if(path.endsWith('/captcha')&&captcha)return captcha();
  return Response.json({});
 });
 const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
 render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[mode==='domain'?'/domain-login?token=fixture':'/login']}>
  {mode==='domain'?<DomainLoginPage/>:<AuthPage/>}
 </MemoryRouter></QueryClientProvider>);
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it.each(['login','install','domain'] as const)('%s 提交失败后在表单就地显示错误和请求编号',async mode=>{
 display(mode);
 const button=await screen.findByRole('button',{name:mode==='domain'?'进入域名管理':mode==='install'?'创建实例':'登录'});
 await waitFor(()=>expect(button).toBeEnabled());
 if(mode!=='domain'){
  fireEvent.change(screen.getByLabelText('用户名'),{target:{value:'fixture'}});
  fireEvent.change(screen.getByLabelText('密码'),{target:{value:crypto.randomUUID()}});
  if(mode==='install')fireEvent.change(screen.getByLabelText('安装令牌'),{target:{value:crypto.randomUUID()}});
 }
 fireEvent.click(button);
 const alert=await screen.findByRole('alert');
 expect(alert).toHaveClass('error-inline');
 expect(alert).toHaveTextContent('请确认登录信息并重试。');
 expect(alert).toHaveTextContent('fixture-request');
 expect(button).toBeEnabled();
});

it.each(['captcha','ldap'] as const)('%s 等待验证码时禁用刷新，失败后只提供一个重试按钮并清除过期答案',async mode=>{
 let finish!:(response:Response)=>void;
 const first=new Promise<Response>(resolve=>{finish=resolve;});
 const failed=()=>Response.json({message:'验证码加载失败。'},{status:403});
 let requests=0;
 display(mode,async()=>{
  requests++;
  if(requests===1)return first;
  if(requests===3)return failed();
  return Response.json({image:'data:image/png;base64,AA=='});
 });
 const directory=mode==='ldap';
 if(directory)fireEvent.click(await screen.findByRole('button',{name:'LDAP 登录'}));
 const form=directory?within(await screen.findByRole('dialog')):screen;
 const label=directory?'目录验证码':'验证码';
 const loading=await form.findByRole('button',{name:'正在加载'+label});
 expect(loading).toBeDisabled();
 expect(loading).toHaveTextContent('正在加载验证码');
 const submit=form.getByRole('button',{name:directory?'登录目录':'登录'});
 expect(submit).toBeDisabled();
 finish(failed());
 const retry=await form.findByRole('button',{name:'重试'+label});
 expect(retry).toBeEnabled();
 expect(form.getAllByRole('button',{name:/重试|刷新/})).toHaveLength(1);
 expect(form.getByRole('alert')).toHaveTextContent('验证码加载失败。');
 fireEvent.click(retry);
 const refresh=await form.findByRole('button',{name:'刷新'+label});
 expect(form.queryByRole('alert')).toBeNull();
 expect(submit).toBeEnabled();
 const answer=form.getByLabelText(label);
 fireEvent.change(answer,{target:{value:'12345'}});
 fireEvent.click(refresh);
 await form.findByRole('button',{name:'重试'+label});
 expect(answer).toHaveValue('');
 expect(submit).toBeDisabled();
 expect(form.queryByRole('img')).toBeNull();
});

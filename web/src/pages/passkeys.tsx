import {useState,type FormEvent} from 'react';
import {useQuery} from '@tanstack/react-query';
import {Fingerprint,Plus,ShieldCheck} from 'lucide-react';
import {toast} from 'sonner';
import {apiOperation,formatTime} from '../lib/api';
import {useAuth} from '../lib/context';
import type {Schemas} from '../generated/contracts';
import {registerPasskey,supportsPasskeys} from '../lib/passkeys';
import {Badge,Button,Drawer,ErrorState,Field,LoadingBoundary,PageHeader} from '../components/ui';

export default function PasskeysPage(){
 const {session}=useAuth();
 const query=useQuery({queryKey:['passkeys',session?.user.id],queryFn:({signal})=>apiOperation('get_api_v1_passkeys',{params:{},signal}),retry:false});
 const [action,setAction]=useState<'register'|Schemas['Passkey']>();
 const [pending,setPending]=useState(false);
 const [error,setError]=useState<unknown>();
 const creating=action==='register';
 const supported=supportsPasskeys();
 function close(){if(!pending){setAction(undefined);setError(undefined);}}
 async function submit(event:FormEvent<HTMLFormElement>){
  event.preventDefault();
  if(!action||pending)return;
  const form=event.currentTarget;
  const fields=new FormData(form);
  const proof={current_password:String(fields.get('current_password')??''),code:String(fields.get('code')??'')};
  const name=String(fields.get('device')??'').trim();
  if(creating&&!name){setError(new Error('请输入设备名称。'));return;}
  setPending(true);setError(undefined);
  try{
   if(creating)await registerPasskey(name,proof);
   else await apiOperation('post_api_v1_passkeys_id_revoke',{params:{id:action.id},json:proof});
   toast.success(creating?'已添加通行密钥':'已撤销通行密钥及其登录会话');
   setAction(undefined);
   await query.refetch();
  }catch(error){
   setError(error);
   for(const field of form.querySelectorAll<HTMLInputElement>('input[name="current_password"],input[name="code"]'))field.value='';
  }finally{setPending(false);}
 }
 return <>
  <PageHeader title="通行密钥" description="用设备的指纹、面容或 PIN 登录。已开启动态口令的账户仍需输入动态口令。"
   action={query.data?.enabled&&<Button variant="primary" disabled={!supported||pending||query.data.items.length>=32} onClick={()=>setAction('register')}><Plus size={16}/>添加通行密钥</Button>}/>
  <LoadingBoundary pending={query.isPending} error={query.error} hasData={!!query.data} retry={()=>query.refetch()}>
   {query.data&&<div className="grid gap-4">
    {!query.data.enabled?<p className="card p-4" role="status">本站未启用通行密钥登录。你仍可撤销旧设备，使用本地密码登录。</p>:
     !supported?<p className="card p-4" role="status">当前浏览器或连接不支持通行密钥。请使用新版浏览器，通过 HTTPS 访问本站。</p>:
     query.data.items.length>=32&&<p className="card p-4" role="status">已达到 32 把密钥的上限，请先撤销不再使用的设备。</p>}
    <section className="card p-5" aria-label="已注册设备">
     <h2>已注册设备 · {query.data.items.length}</h2>
     {!query.data.items.length&&<p className="sub mt-3">暂无通行密钥。添加后，在登录页选择「使用通行密钥」即可验证设备。</p>}
     <ul>{query.data.items.map(key=><li key={key.id} className="flex flex-wrap items-center gap-3 py-4">
      <Fingerprint size={22} aria-hidden="true"/>
      <div className="min-w-0 flex-1 basis-48">
       <div className="flex flex-wrap items-center gap-2"><strong className="break-all">{key.name}</strong>{!key.active&&<Badge>已失效</Badge>}</div>
       <p className="sub">添加于 {formatTime(key.created_at)} · {key.last_used_at?'最近使用 '+formatTime(key.last_used_at):'尚未使用'}</p>
      </div>
      <Button aria-label={'撤销 '+key.name} disabled={pending} onClick={()=>setAction(key)}>撤销</Button>
     </li>)}</ul>
    </section>
    <section className="card p-5" aria-label="账户恢复">
     <h2 className="flex items-center gap-2"><ShieldCheck size={18}/>设备丢失时</h2>
     <p className="sub mt-2">使用本地用户名、密码及已启用的动态口令登录，再撤销丢失设备。撤销会结束这把密钥建立的会话，其他设备不受影响。</p>
     <p className="sub mt-2">修改或重置本地密码后，旧通行密钥会失效，请移除后重新添加。</p>
    </section>
   </div>}
  </LoadingBoundary>
  <Drawer open={!!action} onClose={close} title={creating?'添加通行密钥':'撤销通行密钥'}
   description={creating?'验证本地身份后，请在两分钟内完成设备提示。':'撤销后将立即结束使用这把密钥建立的会话，包括可能正在使用的当前会话。'}>
   {action&&<form onSubmit={submit}>
    {creating?<Field label="设备名称"><input name="device" placeholder="例如，工作手机" required maxLength={80} autoComplete="off"/></Field>:<p className="mb-4 break-all">确认撤销「{action.name}」？</p>}
    <input type="hidden" autoComplete="username" value={session?.user.username??''}/>
    <Field label="当前密码"><input name="current_password" type="password" autoComplete="current-password" required/></Field>
    {session?.user.totp_enabled&&<Field label="动态口令"><input name="code" inputMode="numeric" autoComplete="one-time-code" required pattern="[0-9]{6}" maxLength={6}/></Field>}
    {!!error&&<ErrorState error={error} inline/>}
    <div className="form-actions"><Button disabled={pending} onClick={close}>取消</Button><Button type="submit" pending={pending} variant={creating?'primary':'danger'}>{creating?'验证并添加':'确认撤销'}</Button></div>
   </form>}
  </Drawer>
 </>;
}

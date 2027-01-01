import {Link} from 'react-router-dom';
import {UserReset} from '../components/user-reset';
import {useLayoutEffect,useRef,useState} from 'react';
import {useQuery,useMutation,useQueryClient} from '@tanstack/react-query';
import {Pencil,Plus,Shield,Trash2} from 'lucide-react';
import {toast} from 'sonner';
import {api,errorMessage,formatTime} from '../lib/api';
import {useAuth,useTheme} from '../lib/context';
import type {Domain,List,Session,User} from '../lib/types';
import {domainLabels} from '../lib/domain-labels';
import './admin.css';
import {Badge,Button,Confirm,CopyButton,Drawer,EmptyState,ErrorState,Field,IconButton,LoadingBoundary,PageHeader} from '../components/ui';
export function UsersPage(){const client=useQueryClient();const query=useQuery({queryKey:['users'],queryFn:({signal})=>api<List<User>>('/users',{signal})});const[editing,setEditing]=useState<User|null|undefined>();const[deleting,setDeleting]=useState<User|null>(null);const[granted,setGranted]=useState<User>();const[form,setForm]=useState({username:'',password:'',role:'restricted',enabled:true});const[error,setError]=useState<unknown>();const save=useMutation({mutationFn:()=>api(editing?`/users/${editing.id}`:'/users',{method:editing?'PATCH':'POST',json:editing?{username:form.username,role:form.role,enabled:form.enabled}:{username:form.username,password:form.password,role:form.role}}),onSuccess:()=>{setEditing(undefined);client.invalidateQueries({queryKey:['users']});toast.success('用户已保存');},onError:setError});const remove=useMutation({mutationFn:(id:string)=>api(`/users/${id}`,{method:'DELETE'}),onSuccess:()=>{setDeleting(null);client.invalidateQueries({queryKey:['users']});toast.success('用户已删除');},onError:e=>toast.error(errorMessage(e))});function open(user:User|null){setEditing(user);setError(undefined);setForm({username:user?.username??'',password:'',role:user?.role??'restricted',enabled:user?.enabled??true});}return <><PageHeader title="用户与权限" description="管理员管理实例；受限用户按域名获得明确的读写权限。" action={<Button variant="primary" onClick={()=>open(null)}><Plus size={16}/>新增用户</Button>}/><LoadingBoundary pending={query.isPending} error={query.error} hasData={!!query.data} retry={()=>query.refetch()}><div className="table-card"><div className="table-scroll"><table className="responsive-table">
        <thead><tr><th>用户</th><th>角色</th><th>状态</th><th>动态口令</th><th>操作</th></tr></thead>
        <tbody>{query.data?.items.map(u=><tr key={u.id}>
          <td className="row-title">{u.username}</td>
          <td data-label="角色">{u.role==='admin'?'管理员':'受限用户'}</td>
          <td data-label="状态"><Badge tone={u.enabled?'success':'neutral'}>{u.enabled?'启用':'禁用'}</Badge></td>
          <td data-label="动态口令">{u.totp_enabled?'已开启':'未开启'}</td>
          <td className="row-actions"><div className="actions" style={{justifyContent:'flex-end'}}>{u.role==='restricted'&&<Link to={'/record-grants?user='+encodeURIComponent(u.id)} aria-label={'子域授权 '+u.username}>子域授权</Link>}{u.role==='restricted'&&<IconButton label={`域名授权 ${u.username}`} onClick={()=>setGranted(u)}><Shield size={16}/></IconButton>}<UserReset user={u}/><IconButton label={`编辑 ${u.username}`} onClick={()=>open(u)}><Pencil size={16}/></IconButton><IconButton label={`删除 ${u.username}`} disabled={u.role==='admin'} onClick={()=>setDeleting(u)}><Trash2 size={16}/></IconButton></div></td>
        </tr>)}</tbody>
      </table></div></div></LoadingBoundary><Drawer open={editing!==undefined} onClose={()=>setEditing(undefined)} title={editing?'编辑用户':'创建用户'} footer={<><Button onClick={()=>setEditing(undefined)}>取消</Button><Button variant="primary" pending={save.isPending} type="submit" form="user-form">保存用户</Button></>}><form id="user-form" onSubmit={e=>{e.preventDefault();save.mutate();}}>{!!error&&<ErrorState inline error={error}/>}<Field label="用户名"><input required minLength={2} value={form.username} onChange={e=>setForm({...form,username:e.target.value})}/></Field>{!editing&&<Field label="初始密码" help="至少 12 个字符，最多 72 字节。"><input type="password" minLength={12} required autoComplete="new-password" value={form.password} onChange={e=>setForm({...form,password:e.target.value})}/></Field>}<Field label="角色"><select value={form.role} onChange={e=>setForm({...form,role:e.target.value})}><option value="restricted">受限用户</option><option value="admin">管理员</option></select></Field>{editing&&<label className="check-field"><input type="checkbox" checked={form.enabled} onChange={e=>setForm({...form,enabled:e.target.checked})}/>允许登录</label>}</form></Drawer>{granted&&<GrantsDrawer user={granted} onClose={()=>setGranted(undefined)}/>}<Confirm open={!!deleting} onClose={()=>setDeleting(null)} danger pending={remove.isPending} title="删除用户" description={`删除“${deleting?.username}”及其域名授权，请确认其已不再需要访问实例。`} onConfirm={()=>deleting&&remove.mutate(deleting.id)}/></>;}
function GrantsDrawer({user,onClose}:{user:User;onClose:()=>void}){
  const domains=useQuery({queryKey:['domains','grants'],queryFn:({signal})=>api<List<Domain>>('/domains',{signal})});
  const query=useQuery({queryKey:['grants',user.id],queryFn:({signal})=>api<List<{domain_id:string;permissions:string[]}>>('/users/'+user.id+'/grants',{signal})});
  const [changes,setChanges]=useState<Record<string,string[]>>({});
  const items=domains.data?.items??[];
  const labels=domainLabels(items);
  const permissions=(id:string)=>changes[id]??query.data?.items.find(g=>g.domain_id===id)?.permissions??[];
  const mutation=useMutation({
    mutationFn:()=>api('/users/'+user.id+'/grants',{method:'PUT',json:{items:items.map(d=>({domain_id:d.id,permissions:permissions(d.id)})).filter(g=>g.permissions.length)}}),
    onSuccess:()=>{toast.success('域名授权已保存');onClose();},
  });
  return <Drawer open onClose={onClose} title="域名授权" description="已配置的子域限制会继续生效，写权限同时包含读取权限。" footer={<>
    <Button onClick={onClose}>取消</Button>
    {items.length>0&&<Button variant="primary" pending={mutation.isPending} disabled={!query.data||query.isError||domains.isError} onClick={()=>mutation.mutate()}>保存授权</Button>}
  </>}>
    <div className="change-preview mb-4">授权用户 · {user.username}</div>
    <LoadingBoundary pending={query.isPending||domains.isPending} error={query.error??domains.error} hasData={!!query.data&&!!domains.data}>
      {mutation.error&&<ErrorState inline error={mutation.error}/>}
      {domains.data&&!items.length?<EmptyState title="暂无可授权的域名" description="先添加域名，再为此用户设置读写权限。" action={<Link to="/domains">前往域名列表</Link>}/>:
        <div className="table-scroll"><table className="responsive-table permission-table">
          <thead><tr><th>域名</th><th>读取</th><th>写入</th></tr></thead>
          <tbody>{items.map(d=>{
            const perms=permissions(d.id);
            const label=labels.get(d.id);
            return <tr key={d.id}>
              <td className="row-title mono">{label}</td>
              <td><label><input aria-label={'读取 '+label} type="checkbox" checked={perms.includes('dns:read')} onChange={e=>setChanges({...changes,[d.id]:e.target.checked?['dns:read']:[]})}/><span className="mobile-label">读取</span></label></td>
              <td><label><input aria-label={'写入 '+label} type="checkbox" checked={perms.includes('dns:write')} onChange={e=>setChanges({...changes,[d.id]:e.target.checked?['dns:read','dns:write']:perms.filter(p=>p!=='dns:write')})}/><span className="mobile-label">写入</span></label></td>
            </tr>;
          })}</tbody>
        </table></div>}
    </LoadingBoundary>
  </Drawer>;
}

export function SecurityPage(){
  const {session,setSession}=useAuth();
  const {theme,density,reduceMotion,setDisplayPreferences}=useTheme();
  const [current,setCurrent]=useState('');
  const [password,setPassword]=useState('');
  const [code,setCode]=useState('');
  const [secret,setSecret]=useState<{secret:string;otpauth_uri:string}>();
  const [passwordError,setPasswordError]=useState<unknown>();
  const [totpError,setTotpError]=useState<unknown>();
  const [pending,setPending]=useState('');
  async function perform(action:string,json:unknown){
    const setError=action==='password'?setPasswordError:setTotpError;
    setPending(action);
    setError(undefined);
    try{
      const result=await api<{secret:string;otpauth_uri:string}>('/auth/'+action,{method:'POST',json});
      if(action==='totp/enroll')setSecret(result);
      else if(action==='password'){toast.success('密码已更新，请重新登录');setSession(null);}
      else{
        const me=await api<Session>('/auth/me');
        setSession(me);setSecret(undefined);setCode('');toast.success('账户安全设置已更新');
      }
    }catch(error){setError(error);}
    finally{setPending('');}
  }
  const preferences=useMutation({
    mutationFn:()=>api<Record<string,unknown>>('/auth/preferences',{method:'PUT',json:{theme,density,reduce_motion:reduceMotion}}),
    onSuccess:values=>{if(session)setSession({...session,user:{...session.user,preferences:values}});toast.success('显示偏好已保存');},
  });
  return <>
    <PageHeader title="账户安全" description="管理密码与动态口令；安全变更需要验证当前密码。"/>
    <div className="form-width">
      <section className="card">
        <h2>显示偏好</h2>
        <Field label="显示主题"><select value={theme} onChange={e=>setDisplayPreferences({theme:e.target.value as typeof theme,density,reduceMotion})}><option value="light">浅色</option><option value="dark">深色</option><option value="system">跟随系统</option></select></Field>
        <Field label="表格密度"><select value={density} onChange={e=>setDisplayPreferences({theme,density:e.target.value as typeof density,reduceMotion})}><option value="comfortable">舒适</option><option value="compact">紧凑</option></select></Field>
        <label className="check-field"><input type="checkbox" checked={reduceMotion} onChange={e=>setDisplayPreferences({theme,density,reduceMotion:e.target.checked})}/>减少动态效果</label>
        <p>系统启用减少动态时，控制台会自动遵循。</p>
        {preferences.error&&<ErrorState inline error={preferences.error}/>}
        <Button variant="primary" pending={preferences.isPending} onClick={()=>preferences.mutate()}>保存显示偏好</Button>
      </section>
      <section className="card">
        <h2>更新密码</h2>
        <form onSubmit={e=>{e.preventDefault();perform('password',{current_password:current,password});}} style={{marginTop:20}}>
          <Field label="当前密码"><input type="password" autoComplete="current-password" required value={current} onChange={e=>setCurrent(e.target.value)}/></Field>
          <Field label="新密码" help="至少 12 个字符，最多 72 字节；保存后重新登录。"><input type="password" autoComplete="new-password" required minLength={12} value={password} onChange={e=>setPassword(e.target.value)}/></Field>
          {!!passwordError&&<ErrorState inline error={passwordError}/>}
          <Button type="submit" variant="primary" pending={pending==='password'}>更新密码</Button>
        </form>
      </section>
      <section className="card">
        <div className="card-header"><h2>动态口令（TOTP）</h2><Badge tone={session?.user.totp_enabled?'success':'neutral'}>{session?.user.totp_enabled?'已开启':'未开启'}</Badge></div>
        <Field label="验证当前密码"><input type="password" autoComplete="current-password" value={current} onChange={e=>setCurrent(e.target.value)}/></Field>
        {secret&&<div className="secret-once">
          <strong>在验证器中添加密钥</strong>
          <div className="actions"><code>{secret.secret}</code><CopyButton value={secret.secret}/></div>
          <p>密钥仅在这次设置期间展示。不要发送给他人。</p>
          <a href={secret.otpauth_uri}>使用支持的验证器打开</a>
        </div>}
        {(secret||session?.user.totp_enabled)&&<Field label="6 位动态口令"><input autoComplete="one-time-code" inputMode="numeric" maxLength={6} value={code} onChange={e=>setCode(e.target.value)}/></Field>}
        {!!totpError&&<ErrorState inline error={totpError}/>}
        <div className="actions">
          {session?.user.totp_enabled?<Button variant="danger" pending={pending==='totp/disable'} disabled={!current||code.length!==6} onClick={()=>perform('totp/disable',{password:current,code})}>关闭动态口令</Button>:
            secret?<Button variant="primary" pending={pending==='totp/confirm'} disabled={code.length!==6} onClick={()=>perform('totp/confirm',{code})}>验证并开启</Button>:
              <Button variant="primary" pending={pending==='totp/enroll'} disabled={!current} onClick={()=>perform('totp/enroll',{password:current})}>开启动态口令</Button>}
        </div>
      </section>
    </div>
  </>;
}

function CreatedToken({token}:{token:string}){
  const title=useRef<HTMLHeadingElement>(null);
  useLayoutEffect(()=>{
    title.current?.focus({preventScroll:true});
    title.current?.scrollIntoView?.({block:'start',inline:'nearest'});
  },[token]);
  return <div className="secret-once created-token">
    <h3 ref={title} tabIndex={-1}>请立即保存密钥</h3>
    <div className="actions"><code>{token}</code><CopyButton value={token}/></div>
    <p>关闭面板后无法再次查看，遗失后需撤销并重建。</p>
  </div>;
}

export function TokensPage(){const {session}=useAuth();const [admin,setAdmin]=useState(false);const client=useQueryClient();const query=useQuery({queryKey:['tokens'],queryFn:({signal})=>api<List<{id:string;name:string;scopes:string[];created_at:string;expires_at:string}>>('/tokens',{signal})});const[open,setOpen]=useState(false);const[name,setName]=useState('');const[days,setDays]=useState(90);const[write,setWrite]=useState(false);const[token,setToken]=useState('');const[revoke,setRevoke]=useState<{id:string;name:string}>();const[error,setError]=useState<unknown>();const save=useMutation({mutationFn:()=>api<{token:string}>('/tokens',{method:'POST',json:{name,days,scopes:['dns:read',...(write?['dns:write']:[]),...(admin?['admin']:[])]}}),onSuccess:r=>{setToken(r.token);client.invalidateQueries({queryKey:['tokens']});},onError:setError});const remove=useMutation({mutationFn:(id:string)=>api(`/tokens/${id}`,{method:'DELETE'}),onSuccess:()=>{client.invalidateQueries({queryKey:['tokens']});setRevoke(undefined);toast.success('凭据已撤销');},onError:e=>toast.error(errorMessage(e))});return <><PageHeader title="API 凭据" description="有期限、可撤销的凭据；新密钥仅在创建时展示一次。" action={<Button variant="primary" onClick={()=>{setOpen(true);setWrite(false);setAdmin(false);setToken('');setName('');setError(undefined);}}><Plus size={16}/>创建凭据</Button>}/><div className="mcp-address"><span>MCP 地址</span><code>{location.origin}/mcp</code><CopyButton value={location.origin+'/mcp'} label="复制 MCP 地址"/></div><p className="sub">连接时使用 Bearer 认证，工具权限取决于所选凭据。</p><LoadingBoundary pending={query.isPending} error={query.error} hasData={!!query.data}><div className="table-card"><div className="table-scroll"><table className="responsive-table">
        <thead><tr><th>名称</th><th>权限</th><th>到期时间</th><th>操作</th></tr></thead>
        <tbody>{query.data?.items.map(t=><tr key={t.id}>
          <td className="row-title">{t.name}</td>
          <td data-label="权限">{t.scopes.join(', ')}</td>
          <td data-label="到期时间">{formatTime(t.expires_at)}</td>
          <td className="row-actions"><Button variant="danger" pending={remove.isPending} onClick={()=>setRevoke(t)}>撤销</Button></td>
        </tr>)}</tbody>
      </table></div>{query.data&&!query.data.items.length&&<EmptyState title="还没有 API 凭据" description="为自动化客户端创建只具备所需权限的凭据。"/>}</div></LoadingBoundary><Drawer open={open} onClose={()=>{setOpen(false);setToken('');}} title="创建 API 凭据">{token?<CreatedToken token={token}/>:<form onSubmit={e=>{e.preventDefault();save.mutate();}}>{!!error&&<ErrorState inline error={error}/>}<Field label="名称"><input required value={name} onChange={e=>setName(e.target.value)}/></Field><Field label="有效期（天）"><input type="number" min={1} max={365} value={days} onChange={e=>setDays(Number(e.target.value))}/></Field><label className="check-field"><input type="checkbox" checked={write} onChange={e=>setWrite(e.target.checked)}/>允许 DNS 写入</label>{session?.user.role==='admin'&&!session.domain_id&&<label className="check-field"><input type="checkbox" checked={admin} onChange={e=>setAdmin(e.target.checked)}/>允许管理员操作（含证书、部署和系统设置）</label>}<Button type="submit" variant="primary" pending={save.isPending}>创建凭据</Button></form>}</Drawer><Confirm open={!!revoke} onClose={()=>setRevoke(undefined)} title="撤销 API 凭据" confirmLabel="确认撤销" description={`撤销“${revoke?.name}”后，使用此凭据的客户端将无法访问实例。`} danger pending={remove.isPending} onConfirm={()=>revoke&&remove.mutate(revoke.id)}/></>;}
export {SettingsEditor as SettingsPage} from '../components/settings-editor';
export {AuditLogPage as AuditPage} from './audit';

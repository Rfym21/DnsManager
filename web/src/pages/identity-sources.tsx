import {useState,type FormEvent} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import {Plus,Trash2} from 'lucide-react';
import {toast} from 'sonner';
import {api,formatTime} from '../lib/api';
import type {Domain,List} from '../lib/types';
import {Badge,Button,Confirm,CopyButton,Drawer,ErrorState,Field,IconButton,LoadingBoundary,PageHeader} from '../components/ui';

type Kind='oidc'|'ldap';
type Mapping={group:string;domain_id:string;write:boolean};
type Binding={id:string;username:string;valid_until:string};
type Config={version:number;enabled:boolean;endpoint:string;account:string;ca_pem?:string;directory?:string;base_dn?:string;mappings:Mapping[]};
type Source=Config&{kind:Kind;bindings:Binding[]};
type Sources={items:Source[];callback:string};
const kinds:Kind[]=['oidc','ldap'];
function initial(kind:Kind):Source{return {kind,version:0,enabled:false,endpoint:'',account:'',mappings:[],bindings:[],...(kind==='ldap'?{directory:'openldap',base_dn:''}:{})};}
function configuration(source:Source):Config{
 const {version,enabled,endpoint,account,ca_pem,directory,base_dn,mappings}=source;
 return {version,enabled,endpoint,account,ca_pem,directory,base_dn,mappings};
}

export default function IdentitySources(){
 const sources=useQuery({queryKey:['identity-sources'],queryFn:({signal})=>api<Sources>('/identity-sources',{signal})});
 return <>
  <PageHeader title="外部身份源" description="为 OIDC 和 LDAP 分别配置登录入口。本地管理员始终可以使用自己的密码登录。"/>
  <LoadingBoundary pending={sources.isPending} error={sources.error} retry={()=>void sources.refetch()}>
   {sources.data&&<>
    <section className="card"><h2>接入顺序</h2><p>先保存停用状态的配置，再绑定独立账户。需要限制主机、记录类型或操作时，先到<Link className="underline whitespace-nowrap" to="/users">用户管理</Link>预设子域授权，再启用身份源。</p>
     <p>仅匹配指定组的成员可以登录。重新登录或保存配置会撤销旧凭据并取消未完成任务。每次授权最多有效 15 分钟。</p>
    </section>
    {kinds.map(kind=>{
     const source=sources.data.items.find(s=>s.kind===kind)??initial(kind);
     return <SourceCard key={kind} source={source} callback={sources.data.callback}/>;
    })}
   </>}
  </LoadingBoundary>
 </>;
}

type Operation={path:string;method:'PUT'|'POST'|'DELETE';json?:unknown};
function SourceCard({source,callback}:{source:Source;callback:string}){
 const {kind,enabled,version,bindings}=source;
 const title=kind.toUpperCase();
 const client=useQueryClient();
 const [dialog,setDialog]=useState<'edit'|'bind'|'disable'|Binding>();
 const [pending,setPending]=useState(false);
 const [failure,setFailure]=useState<unknown>();
 const root='/identity-sources/'+kind;
 function close(){if(!pending){setDialog(undefined);setFailure(undefined);}}
 async function submit(op:Operation){
  setPending(true);setFailure(undefined);
  try{
   await api(root+op.path,{method:op.method,json:op.json});
   setDialog(undefined);
   await Promise.all([['identity-sources'],['users'],['grants']].map(queryKey=>client.invalidateQueries({queryKey})));
   toast.success(title+' 身份源已更新');
  }catch(error){setFailure(error);}finally{setPending(false);}
 }
 return <section className="card" aria-label={title+' 身份源'}>
  <div className="card-header"><h2>{title}</h2><Badge tone={enabled?'success':'neutral'}>{enabled?'已启用':version?'已停用':'未配置'}</Badge></div>
  <p className="break-all">{source.endpoint||(kind==='oidc'?'使用授权码、PKCE 和已签名的 ID 令牌。':'通过 LDAPS 连接 OpenLDAP 或 Active Directory。')}</p>
  {kind==='oidc'&&<div className="toolbar-group mt-2"><span className="sub">回调地址</span><code className="break-all">{callback}</code><CopyButton value={callback} label="复制 OIDC 回调地址"/></div>}
  {version>0&&<p>{source.mappings.length} 条组映射 · {bindings.length} 个受限账户</p>}
  <div className="toolbar-group mt-4">
   <Button onClick={()=>setDialog('edit')}>{version?'编辑':'配置'} {title}</Button>
   {!!version&&<Button onClick={()=>setDialog('bind')}><Plus size={16}/>绑定账户</Button>}
   {enabled&&<Button variant="danger" onClick={()=>setDialog('disable')}>停用 {title}</Button>}
  </div>
  {bindings.length>0&&<ul className="mt-4">{bindings.map(binding=><li key={binding.id} className="toolbar flex-wrap">
   <div><strong className="break-all">{binding.username}</strong><p>上次授权截止时间 · {formatTime(binding.valid_until)}</p></div>
   <Button variant="ghost" aria-label={'解除绑定 '+binding.username} onClick={()=>setDialog(binding)}>解除绑定</Button>
  </li>)}</ul>}
  {dialog==='edit'&&<Editor source={source} close={close} failure={failure} pending={pending} submit={submit}/>}
  {dialog==='bind'&&<Drawer open onClose={close} title={'绑定 '+title+' 账户'} description="只创建受限账户。请先核实稳定标识，不能使用邮箱或已有本地用户名合并账户。">
   <form onSubmit={event=>{event.preventDefault();const data=new FormData(event.currentTarget);void submit({path:'/bindings',method:'POST',json:{version,username:data.get('username'),subject:data.get('subject')}});}}>
    <Field label="新账户名称"><input name="username" autoComplete="off" required minLength={2} maxLength={128}/></Field>
    <Field label={kind==='oidc'?'主体标识（sub）':source.directory==='ad'?'对象标识（objectGUID）':'对象标识（entryUUID）'} help={kind==='oidc'?'取自该发行者签发给当前客户端的 ID 令牌。':'使用带连字符的标准 UUID。'}><input name="subject" required autoComplete="off" maxLength={255}/></Field>
    {!!failure&&<ErrorState inline error={failure}/>}
    <div className="form-actions"><Button onClick={close} disabled={pending}>取消</Button><Button type="submit" variant="primary" pending={pending}>创建绑定</Button></div>
   </form>
  </Drawer>}
  {dialog==='disable'&&<Confirm open onClose={close} pending={pending} title={'停用 '+title+' 登录'} description="此身份源下所有会话和令牌将失效，未完成任务将取消。保留账户绑定和原有子域限制。" error={failure} onConfirm={()=>void submit({path:'',method:'PUT',json:{...configuration(source),enabled:false}})}/>}
  {typeof dialog==='object'&&<Confirm open onClose={close} pending={pending} danger title={'解除绑定并删除 '+dialog.username} description="此受限账户、子域授权和所有凭据将删除，未完成任务将取消。若重新绑定，需重新配置子域限制。" error={failure} onConfirm={()=>void submit({path:'/bindings/'+dialog.id,method:'DELETE'})}/>}
 </section>;
}

function Editor({source,close,failure,pending,submit}:{source:Source;close:()=>void;failure:unknown;pending:boolean;submit:(op:Operation)=>Promise<void>}){
 const [config,setConfig]=useState(()=>configuration(source));
 const ldap=source.kind==='ldap';
 const locked=source.bindings.length>0;
 const domains=useQuery({queryKey:['domains','identity-sources'],queryFn:({signal})=>api<List<Domain>>('/domains',{signal})});
 const items=domains.data?.items??[];
 function change(index:number,patch:Partial<Mapping>){setConfig({...config,mappings:config.mappings.map((m,i)=>index===i?{...m,...patch}:m)});}
 function save(event:FormEvent<HTMLFormElement>){
  event.preventDefault();
  const secret=new FormData(event.currentTarget).get('secret');
  void submit({path:'',method:'PUT',json:secret?{...config,secret}:config});
 }
 return <Drawer open onClose={close} title={source.kind.toUpperCase()+' 登录配置'} description={locked?'已有绑定时不能修改身份源地址、账户或目录范围。':'登录入口仅可在 HTTPS 站点启用。'}>
  <form onSubmit={save}>
   <Field label={ldap?'LDAPS 地址':'发行者地址'} help={ldap?'例如 ldaps://directory.example.test:636':'填写 https:// 开头的 issuer，保留原有路径和末尾斜线。'}><input type="url" required disabled={locked} maxLength={1024} value={config.endpoint} onChange={e=>setConfig({...config,endpoint:e.target.value})}/></Field>
   {ldap&&<>
    <Field label="目录类型"><select disabled={locked} value={config.directory} onChange={e=>setConfig({...config,directory:e.target.value})}><option value="openldap">OpenLDAP · uid</option><option value="ad">Active Directory · sAMAccountName</option></select></Field>
    <Field label="搜索范围（Base DN）"><input required disabled={locked} maxLength={1024} value={config.base_dn} onChange={e=>setConfig({...config,base_dn:e.target.value})}/></Field>
   </>}
   <Field label={ldap?'只读查询账户（Bind DN）':'客户端 ID'}><input required disabled={locked} maxLength={1024} value={config.account} onChange={e=>setConfig({...config,account:e.target.value})}/></Field>
   <Field label={ldap?'查询账户密码':'客户端密钥'} help={source.version?'留空保留现有凭据。更改端点、账户或 CA 时请重新填写。':undefined}><input name="secret" type="password" autoComplete="new-password" required={!source.version} maxLength={4096}/></Field>
   <Field label="CA 证书（可选）" help="留空使用系统信任库。填写后只信任指定的 PEM 证书。"><textarea rows={3} maxLength={65536} value={config.ca_pem??''} onChange={e=>setConfig({...config,ca_pem:e.target.value})}/></Field>
   <div className="card-header"><h3>组与域名映射</h3><Button onClick={()=>setConfig({...config,mappings:[...config.mappings,{group:'',domain_id:'',write:false}]})} disabled={config.mappings.length>=256}><Plus size={16}/>添加映射</Button></div>
   <p className="sub mb-4">{ldap?'精确匹配 memberOf 返回的完整组 DN。':'精确匹配 ID 令牌 groups 数组的组名。'} 未映射的组没有权限。未设子域限制时，授权覆盖整个域名。</p>
   {domains.error&&<ErrorState inline error={domains.error} retry={()=>void domains.refetch()}/>}
   {config.mappings.map((m,i)=><fieldset key={i} className="field-set">
    <legend>映射 {i+1}</legend>
    <Field label={ldap?'目录组 DN':'组名'}><input value={m.group} required maxLength={1024} onChange={e=>change(i,{group:e.target.value})}/></Field>
    <Field label="域名与平台账户" showSelection><select value={m.domain_id} required onChange={e=>change(i,{domain_id:e.target.value})}>
     <option value="">请选择域名</option>
     {m.domain_id&&!items.some(d=>d.id===m.domain_id)&&<option value={m.domain_id}>待核实 · {m.domain_id}</option>}
     {items.map(d=><option key={d.id} value={d.id}>{d.name} · {d.provider} · {d.account_id}</option>)}
    </select></Field>
    <div className="card-header"><label className="check-field"><input type="checkbox" checked={m.write} onChange={e=>change(i,{write:e.target.checked})}/>允许写入（默认只读）</label><IconButton label={'移除映射 '+(i+1)} onClick={()=>setConfig({...config,mappings:config.mappings.filter((_,j)=>i!==j)})}><Trash2 size={16}/></IconButton></div>
   </fieldset>)}
   <label className="check-field"><input type="checkbox" checked={config.enabled} onChange={e=>setConfig({...config,enabled:e.target.checked})}/>启用 {source.kind.toUpperCase()} 登录</label>
   <p className="sub">保存会撤销此来源的旧凭据和未完成任务，保留子域限制。</p>
   {!!failure&&<ErrorState inline error={failure}/>}
   <div className="form-actions"><Button onClick={close} disabled={pending}>取消</Button><Button type="submit" variant="primary" pending={pending}>保存配置</Button></div>
  </form>
 </Drawer>;
}

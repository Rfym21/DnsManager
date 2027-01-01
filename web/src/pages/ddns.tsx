import {useEffect,useRef,useState,type FormEvent} from 'react';
import {useQuery} from '@tanstack/react-query';
import {Plus,RefreshCw} from 'lucide-react';
import {toast} from 'sonner';
import {APIError,apiOperation,formatTime} from '../lib/api';
import {useAuth} from '../lib/context';
import {absoluteName} from '../lib/records';
import type {RequestBody,Schemas,Success} from '../generated/contracts';
import {Badge,Button,Confirm,CopyButton,Drawer,EmptyState,ErrorState,Field,LoadingBoundary,PageHeader,Pagination} from '../components/ui';
import './ddns.css';

type Device=Schemas['DDNSToken'];
type Zone=Schemas['Domain'];
type Create=RequestBody<'post_api_v1_domains_id_ddns_tokens'>;
type Issued=Success<'post_api_v1_domains_id_ddns_tokens'>;
type Action={kind:'create'}|{kind:'rotate'|'revoke'|'example';device:Device};
const pageSize=50;
const containsCredential=(text:string)=>/ddns_[a-f0-9]{64}/i.test(text);

function domainTarget(domain:Zone,account:Pick<Zone,'provider'|'account_id'>=domain){
  const zone=domain.provider_domain_id?'区域 ID '+domain.provider_domain_id:'域名 ID '+domain.id;
  return [domain.name,account.provider,account.account_id,zone].join(' · ');
}
function deviceTarget(domain:Zone,device:Device){
  return `${domainTarget(domain,device)}。设备 ${device.label}（用户 ${device.user_id}），绑定 ${device.hostname} ${device.type}，记录 ID ${device.record_id}。`;
}
function isExpired(device:Device){return !(Date.parse(device.expires_at)>Date.now());}
function safeError(e:unknown){
  if(e instanceof APIError){
    if(e.status===403)return new Error('请核对本人登录状态、设备归属以及记录的读取和更新权限。');
    if(e.status===409)return new Error('凭据或目标记录已变化，请刷新列表后重试。');
    if(e.status===422)return new Error('无法核对设备资料，请检查单条记录、设备名称、有效期及平台连接。');
    if(e.status===503)return new Error('站点尚未启用设备更新，或服务暂时不可用。');
  }
  return new Error('未能确认操作结果。请刷新设备列表，必要时轮换或撤销凭据。');
}

export default function DDNSPage(){
  const {session,loading}=useAuth();
  if(loading)return <LoadingBoundary pending><div/></LoadingBoundary>;
  if(!session||session.domain_id||session.user.role==='domain')return <EmptyState title="请使用本人账户登录" description="单域快速登录无法管理 DDNS 设备。"/>;
  return <DeviceManager key={session.user.id} user={session.user.id} admin={session.user.role==='admin'}/>;
}

function DeviceManager({user,admin}:{user:string;admin:boolean}){
  const startRef=useRef<HTMLDivElement>(null);
  const [page,setPage]=useState(1);
  const [text,setText]=useState('');
  const [search,setSearch]=useState('');
  const [selected,setSelected]=useState('');
  const domains=useQuery({queryKey:['ddns-domains',user,search,page],gcTime:0,queryFn:({signal})=>
    apiOperation('get_api_v1_domains',{params:{},query:{page,page_size:pageSize,search},signal})});
  const available=domains.isError?[]:domains.data?.items??[];
  const total=domains.isError?0:domains.data?.pagination.total??0;
  const domain=available.find(v=>v.id===selected)??(!selected&&total===1?available[0]:undefined);
  function changePage(n:number){setSelected('');setPage(n);}
  return <>
    <PageHeader title="DDNS 设备" description="为路由器或 NAS 绑定一条已有的 A 或 AAAA 记录。设备只能更新该记录的地址。"/>
    <div className="card" ref={startRef} tabIndex={-1}>
      <form className="ddns-select" onSubmit={e=>{e.preventDefault();if(containsCredential(text)){setText('');toast.error('请勿在搜索框中输入设备凭据');return;}setSearch(text.trim());changePage(1);}}>
        <Field label="查找域名"><input type="search" value={text} placeholder="输入域名或备注" onChange={e=>setText(e.target.value)}/></Field>
        <Button type="submit" pending={domains.isFetching}>查找</Button>
        <Field label="域名和平台账户"><select value={domain?.id??''} disabled={!available.length||domains.isError} onChange={e=>setSelected(e.target.value)}>
          <option value="" disabled>请选择托管域名</option>
          {available.map(v=><option key={v.id} value={v.id}>{domainTarget(v)}</option>)}
        </select></Field>
      </form>
      {domain&&<div className="field-selection ddns-target" aria-live="polite">{domainTarget(domain)}</div>}
      {(page>1||total>pageSize)&&<Pagination page={page} total={total} pageSize={pageSize} onPage={changePage} startRef={startRef}/>}
    </div>
    <LoadingBoundary pending={domains.isPending} error={domains.error} retry={()=>domains.refetch()}>
      {domain?<DeviceList key={domain.id} domain={domain} user={user} admin={admin}/>:<EmptyState title={available.length?'请选择托管域名':'暂无匹配的授权域名'} description={available.length?'请核对平台和账户，避免选错同名域名。':'请检查搜索条件和记录读取权限。'}/>}
    </LoadingBoundary>
  </>;
}

function DeviceList({domain,user,admin}:{domain:Zone;user:string;admin:boolean}){
  const id=domain.id;
  const [action,setAction]=useState<Action>();
  const [pending,setPending]=useState(false);
  const [error,setError]=useState<Error>();
  const [issued,setIssued]=useState<Issued>();
  const query=useQuery({queryKey:['ddns-devices',user,id],gcTime:0,queryFn:({signal})=>
    apiOperation('get_api_v1_domains_id_ddns_tokens',{params:{id},signal})});
  const data=query.data;
  const canWrite=admin||!!domain.permissions?.includes('dns:write');
  const canIssue=!!data?.enabled&&data.supported&&canWrite&&!query.error;
  const devices=(data?.items??[]).filter(v=>v.domain_id===id&&(admin||v.user_id===user));
  function close(){
    if(pending)return;
    setAction(undefined);setError(undefined);setIssued(undefined);
    if(issued)void query.refetch();
  }
  useEffect(()=>{
    if(!issued)return;
    const discard=()=>setIssued(undefined);
    window.addEventListener('pagehide',discard);
    return ()=>window.removeEventListener('pagehide',discard);
  },[issued]);
  // The only plaintext response stays in this mounted dialog. React Query's
  // mutation and query caches must never retain the returned credential.
  async function submit(input?:Create){
    if(!action||pending||action.kind==='example'||(action.kind!=='revoke'&&!canIssue))return;
    setPending(true);setError(undefined);
    try{
      if(action.kind==='create'){
        if(!input)return;
        setIssued(await apiOperation('post_api_v1_domains_id_ddns_tokens',{params:{id},json:input}));
      }else{
        const params={id,device:action.device.id};
        if(action.kind==='rotate')setIssued(await apiOperation('post_api_v1_domains_id_ddns_tokens_device_rotate',{params,json:{}}));
        else {await apiOperation('delete_api_v1_domains_id_ddns_tokens_device',{params});toast.success('设备凭据已撤销');void query.refetch();}
      }
      setAction(undefined);
    }catch(e){setError(safeError(e));}finally{setPending(false);}
  }
  const current=action&&action.kind!=='create'?devices.find(v=>v.id===action.device.id):undefined;
  if(issued)return <Configuration domain={domain} device={issued.item} token={issued.token} close={close}/>;
  return <LoadingBoundary pending={query.isPending} error={query.error} retry={()=>query.refetch()}>
    {data&&!query.error&&<>
      <div className="toolbar ddns-toolbar">
        <div className="toolbar-group"><h2>设备列表</h2><Badge tone={data.enabled&&data.supported?'success':'warning'}>{!data.enabled?'站点未启用':!data.supported?'平台暂不支持':'设备更新已启用'}</Badge></div>
        <div className="toolbar-group"><Button pending={query.isFetching} onClick={()=>query.refetch()}><RefreshCw size={15}/>刷新</Button>
          <Button disabled={!canIssue} variant="primary" onClick={()=>setAction({kind:'create'})}><Plus size={16}/>添加设备</Button></div>
      </div>
      {!canIssue&&<p className="change-preview ddns-message">{!data.enabled?'站点未启用 DDNS 更新，已有凭据仍可撤销。':!data.supported?'此平台无法安全绑定单条记录，暂时不能发放或轮换凭据。':'添加和轮换凭据需要目标记录的读取及更新权限。'}</p>}
      <div className="table-card"><div className="table-scroll"><table className="responsive-table" aria-label="DDNS 设备列表"><thead><tr>
        <th>设备 / 所属用户</th><th>绑定记录</th><th>状态</th><th>到期时间</th><th>上次使用</th><th>操作</th>
      </tr></thead><tbody>{devices.map(v=>{
        const mine=v.user_id===user;
        const valid=!v.revoked_at&&!isExpired(v);
        return <tr key={v.id}>
          <td className="row-title"><strong>{v.label}</strong><span className="cell-secondary">{mine?'本人':v.user_id}</span></td>
          <td data-label="绑定记录">{v.hostname} · {v.type}<span className="cell-secondary">记录 ID {v.record_id}</span></td>
          <td data-label="状态"><Badge tone={valid&&data.enabled&&data.supported?'success':'neutral'}>{v.revoked_at?'已撤销':!valid?'已过期':!data.enabled||!data.supported?'已暂停':'有效'}</Badge></td>
          <td data-label="到期时间">{formatTime(v.expires_at)}</td><td data-label="上次使用">{formatTime(v.last_used_at??undefined)}</td>
          <td className="row-actions"><div className="actions">
            {mine&&valid&&<Button onClick={()=>setAction({kind:'example',device:v})}>配置示例</Button>}
            {mine&&valid&&canIssue&&<Button onClick={()=>setAction({kind:'rotate',device:v})}>轮换</Button>}
            {!v.revoked_at&&<Button onClick={()=>setAction({kind:'revoke',device:v})}>撤销</Button>}
          </div></td>
        </tr>;
      })}</tbody></table></div>
      {!devices.length&&<EmptyState title="暂无设备" description={canIssue?'添加设备后可查看绑定记录、使用时间和凭据状态。':'当前域名下没有可见的设备凭据。'}/>}
      </div>
      {action?.kind==='create'&&canIssue&&<IssueForm domain={domain} user={user} pending={pending} error={error} close={close} issue={submit}/>}
      {current&&action?.kind==='rotate'&&canIssue&&current.user_id===user&&!current.revoked_at&&!isExpired(current)&&
        <Confirm open title="轮换设备凭据" confirmLabel="确认轮换" description={deviceTarget(domain,current)+'旧凭据立即失效，到期日不变，请同步更新设备配置。'} pending={pending} error={error} onClose={close} onConfirm={()=>submit()}/>}
      {current&&action?.kind==='revoke'&&!current.revoked_at&&<Confirm open danger title="撤销设备凭据" confirmLabel="确认撤销" description={deviceTarget(domain,current)+'撤销后设备将无法更新地址，原解析记录保留。'} pending={pending} error={error} onClose={close} onConfirm={()=>submit()}/>}
      {action?.kind==='example'&&current&&<Configuration domain={domain} device={current} close={close}/>}
    </>}
  </LoadingBoundary>;
}

function IssueForm({domain,user,pending,error,close,issue}:{domain:Zone;user:string;pending:boolean;error?:Error;close:()=>void;issue:(body:Create)=>void}){
  const [label,setLabel]=useState('');
  const [days,setDays]=useState('90');
  const [type,setType]=useState<Create['type']>('A');
  const [text,setText]=useState('');
  const [search,setSearch]=useState('');
  const [page,setPage]=useState(1);
  const [selected,setSelected]=useState('');
  const records=useQuery({queryKey:['ddns-records',user,domain.id,type,search,page],gcTime:0,queryFn:({signal})=>
    apiOperation('get_api_v1_domains_id_records',{params:{id:domain.id},query:{type,page,page_size:pageSize,search},signal})});
  const options=(records.isError?[]:records.data?.items??[]).filter(v=>v.type===type&&!!v.name&&!v.name.includes('*')&&!!v.id&&/^[a-zA-Z0-9_-]{1,128}$/.test(v.id)&&
    (!v.values?.length||v.values.length===1&&v.values[0]===v.value));
  const zone=domain.ascii_name||domain.name;
  const hostname=(row:Schemas['DNSRecord'])=>absoluteName(row.name.trim().toLowerCase().replace(/[.]$/,''),zone);
  const key=(v:Schemas['DNSRecord'])=>JSON.stringify([v.id,v.name,v.type,v.value,v.line,v.version]);
  const record=options.find(v=>key(v)===selected);
  function selectPage(n:number){setSelected('');setPage(n);}
  function submit(e:FormEvent){
    e.preventDefault();
    if(!record?.id||records.error||records.isFetching||pending||containsCredential(label))return;
    issue({label:label.trim(),record_id:record.id,hostname:hostname(record),type,expires_in_days:Number(days)});
  }
  return <Drawer open title="添加 DDNS 设备" description="选择要更新的记录。" onClose={close}>
    <p className="ddns-target ddns-message">{domainTarget(domain)}</p>
    <form className="ddns-search" onSubmit={e=>{e.preventDefault();if(containsCredential(text)){setText('');toast.error('请勿在搜索框中输入设备凭据');return;}setSearch(text.trim());selectPage(1);}}>
      <Field label="记录类型"><select disabled={pending} value={type} onChange={e=>{setType(e.target.value as Create['type']);selectPage(1);}}><option>A</option><option>AAAA</option></select></Field>
      <Field label="搜索记录"><input type="search" disabled={pending} value={text} placeholder="主机名或地址" onChange={e=>setText(e.target.value)}/></Field>
      <Button type="submit" pending={records.isFetching} disabled={pending}>查找</Button>
    </form>
    <form onSubmit={submit}>
      <Field label="绑定记录" help="仅可绑定一条有独立 ID 的单值记录。删除后同名重建需要重新发放凭据。">
        <select required value={record?selected:''} disabled={pending||records.isFetching||!!records.error} onChange={e=>setSelected(e.target.value)}>
          <option value="" disabled>请选择 {type} 记录</option>
          {options.map(v=><option key={key(v)} value={key(v)}>{hostname(v)} · {v.value} · {v.line||'默认线路'} · {v.id}</option>)}
        </select>
      </Field>
      {!!records.error&&<ErrorState inline error={safeError(records.error)} retry={()=>records.refetch()}/>}
      {!records.error&&!records.isPending&&!options.length&&<p className="ddns-message sub">本页没有可绑定的单值 {type} 记录。</p>}
      {!records.error&&(page>1||(records.data?.pagination.total??0)>pageSize)&&<Pagination page={page} total={records.data?.pagination.total} pageSize={pageSize} onPage={selectPage} resetDrawer/>}
      <Field label="设备名称" error={containsCredential(label)?'设备名称不得包含凭据':undefined}><input required maxLength={80} disabled={pending} value={label} placeholder="例如家庭路由器" onChange={e=>setLabel(e.target.value)}/></Field>
      <Field label="有效天数" help="1 至 365 天。外部登录用户的有效期可能会缩短，以实际到期时间为准。"><input type="number" required min={1} max={365} disabled={pending} value={days} onChange={e=>setDays(e.target.value)}/></Field>
      {record&&<div className="change-preview ddns-target" aria-live="polite">
        <strong>核对绑定目标</strong>
        <p>{domainTarget(domain)}</p>
        <p>{hostname(record)} · {record.type} · {record.value}</p>
        <p>{record.line||'默认线路'} · 记录 ID {record.id}</p>
        <p>设备仅可更新此记录的地址。发放时将再次核对读取和更新权限。</p>
      </div>}
      {error&&<ErrorState error={error} inline/>}
      <div className="form-actions"><Button onClick={close} disabled={pending}>取消</Button>
        <Button type="submit" variant="primary" pending={pending} disabled={!record||!label.trim()||containsCredential(label)||!!records.error||records.isFetching}>发放凭据</Button></div>
    </form>
  </Drawer>;
}

function Configuration({domain,device,token,close}:{domain:Zone;device:Device;token?:string;close:()=>void}){
  const origin='https://'+window.location.host;
  const base=origin+'/ddns/update?domains='+encodeURIComponent(device.hostname)+'&token=<设备凭据>';
  const explicit=device.type==='A'?'&ip=192.0.2.1':'&ipv6=2001:db8::1';
  return <Drawer open title={token?'保存设备凭据':'DuckDNS 配置示例'} description="请核对设备与绑定记录。" onClose={close}>
    {token&&<div className="secret-once"><strong>凭据仅展示一次</strong><p>关闭后无法再次查看，请单独保存到设备的凭据栏。</p>
      <div className="ddns-copy"><code>{token}</code><CopyButton value={token} label="复制设备凭据"/></div>
    </div>}
    <p className="ddns-target ddns-message">{deviceTarget(domain,device)}到期时间 {formatTime(device.expires_at)}</p>
    <div className="card"><h3>DuckDNS 兼容配置</h3>
      <p>将 &lt;设备凭据&gt; 替换为单独保存的凭据。显式地址示例使用文档地址，请替换为实际公网地址。</p>
      {[['指定 '+(device.type==='A'?'IPv4':'IPv6')+' 地址',base+explicit],['自动推断来源地址',base]].map(([title,url])=><div key={title} className="ddns-example">
        <strong>{title}</strong><div className="ddns-copy"><code>{url}</code><CopyButton value={url} label={'复制'+title+'示例'}/></div>
      </div>)}
      <p>推断地址的网络类型需与记录一致。通过代理时仅支持站点已信任的单层代理。地址未变时跳过写入。</p>
      <p>成功返回 OK，失败返回 KO。附加 &amp;verbose=true 可查看 UPDATED 或 NOCHANGE。</p>
    </div>
    <div className="change-preview">仅通过 HTTPS 配置设备。请勿在浏览器地址栏测试含凭据的 URL，代理和设备日志应隐藏查询参数。</div>
    <div className="form-actions"><Button variant="primary" onClick={close}>{token?'已保存，关闭':'关闭示例'}</Button></div>
  </Drawer>;
}

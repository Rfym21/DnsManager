import {useCallback,useRef,useState,type Ref} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {Link,useSearchParams} from 'react-router-dom';
import {Plus,RefreshCw,ShieldCheck,Trash2} from 'lucide-react';
import {toast} from 'sonner';
import {Badge,Button,Confirm,EmptyState,Field,IconButton,LoadingBoundary,PageHeader} from '../components/ui';
import {api,apiOperation} from '../lib/api';
import {useAuth} from '../lib/context';
import type {Schemas} from '../generated/contracts';
import type {Account,Domain,List,User} from '../lib/types';
import './record-grants.css';

type Grant = Schemas['RecordGrantState'];
type Rule = Schemas['RecordGrantRule'];
type Action = Rule['actions'][number];
type Intent = 'save'|'deny'|'restore';
const actions: Record<Action,string> = {read:'读取',create:'新增',update:'修改与备注',status:'启用与暂停',delete:'删除'};
const common = ['A','AAAA','CNAME','TXT','MX','NS','SRV','CAA'];
const other = ['ALIAS','SPF','PTR','HTTPS','SVCB','SOA','NAPTR','DS','DNSKEY','TLSA','SSHFP','URI','ANAME','DNAME','APP','REDIRECT_URL','FORWARD_URL'];
const emptyRule = ():Rule => ({name:'',subtree:false,types:[],actions:['read']});
const toggle = <T,>(items:T[],value:T) => items.includes(value)?items.filter(x=>x!==value):[...items,value];
const queryKey = (user:string,domain:string) => ['record-grants',user,domain];


function owner(name:string,domain:Domain){
  const zone = domain.ascii_name || domain.name;
  const raw = name.trim().toLowerCase();
  if(raw==='@')return zone;
  if(!raw || /[\s/?#:\\%[\]@]/u.test(raw) || raw.includes('..') || raw.replace(/^\*\./,'').includes('*') && raw!=='*')return '';
  try {
    const host = new URL('https://'+raw.replace(/\.$/,'')+'.invalid').hostname.slice(0,-8);
    if(!host || host.split('.').some(part=>!part || part.length>63 || part.startsWith('-') || part.endsWith('-')))return '';
    if(host===zone || host.endsWith('.'+zone))return host;
    return raw.endsWith('.')?'':host+'.'+zone;
  }catch{return '';}
}

function RuleFields({rule,index,change,remove,domain,hostRef}:{rule:Rule;index:number;change:(r:Rule)=>void;remove:()=>void;domain:Domain;hostRef:Ref<HTMLInputElement>}){
  const fqdn=owner(rule.name,domain);
  const wildcard=rule.name.trim().startsWith('*');
  const typeToggle=(kind:string)=><label className="check-field" key={kind}><input type="checkbox" checked={rule.types.includes(kind)} onChange={()=>change({...rule,types:toggle(rule.types,kind)})}/>{kind}</label>;
  return <fieldset className="grant-rule">
    <legend>规则 {index+1}</legend>
    <div className="grant-fields">
      <Field label="主机名" help="根域填 @，*.dev 仅匹配通配符记录。" error={rule.name && !fqdn?'主机名无效或不属于所选域名':undefined}>
        <input ref={hostRef} value={rule.name} placeholder="例如 dev" maxLength={253} onChange={e=>change({...rule,name:e.target.value,subtree:rule.subtree&&!e.target.value.trim().startsWith('*')})}/>
      </Field>
      <Field label="继承范围"><select value={rule.subtree?'tree':'exact'} onChange={e=>change({...rule,subtree:e.target.value==='tree'})}>
        <option value="exact">仅此主机</option><option value="tree" disabled={wildcard}>此主机及所有下级</option>
      </select></Field>
      <IconButton label={'移除规则 '+(index+1)} onClick={remove}><Trash2 size={16}/></IconButton>
    </div>
    <div className="grant-choices" role="group" aria-label="记录类型"><strong>记录类型</strong>{common.map(typeToggle)}</div>
    <details open={rule.types.some(type=>other.includes(type))||undefined}><summary>其他记录类型</summary><div className="grant-choices">{other.map(typeToggle)}</div></details>
    <div className="grant-choices" role="group" aria-label="允许动作"><strong>允许动作</strong>{(Object.keys(actions) as Action[]).map(key=><label className="check-field" key={key}><input type="checkbox" checked={rule.actions.includes(key)} disabled={key==='read'} onChange={()=>change({...rule,actions:toggle(rule.actions,key)})}/>{actions[key]}</label>)}</div>
  </fieldset>;
}

function GrantEditor({saved,domain,target,refresh}:{saved:Grant;domain:Domain;target:string;refresh:()=>void}){
  const client=useQueryClient();
  const [rules,setRules]=useState<Rule[]>(saved.rules);
  const [intent,setIntent]=useState<Intent>();
  const focusNextHost=useRef(false);
  const focusAddedHost=useCallback((host:HTMLInputElement|null)=>{
    if(!host||!focusNextHost.current)return;
    focusNextHost.current=false;
    host.focus({preventScroll:true});
    host.scrollIntoView?.({block:'center',inline:'nearest'});
  },[]);
  function addRule(){
    focusNextHost.current=true;
    setRules([...rules,emptyRule()]);
  }
  const names=rules.map(rule=>owner(rule.name,domain));
  const noBaseline=!saved.permissions.length;
  const canRead=saved.permissions.includes('dns:read')||saved.permissions.includes('*')||(noBaseline&&!saved.external);
  const canWrite=saved.permissions.includes('dns:write')||saved.permissions.includes('*')||(noBaseline&&!saved.external);
  const baseline=noBaseline?'暂无域名授权':canWrite?'读写':'只读';
  const valid=rules.length>0&&rules.every((r,i)=>names[i]&&names[i].length<=253&&r.types.length>0);
  const dirty=JSON.stringify(rules)!==JSON.stringify(saved.rules);
  const overlap=rules.some((r,i)=>rules.some((other,j)=>i!==j&&!!names[i]&&(names[i]===names[j]||other.subtree&&names[i].endsWith('.'+names[j]))&&r.types.some(type=>other.types.includes(type))));
  const writeConflict=!canWrite && rules.some(r=>r.actions.length>1);
  const change=useMutation({mutationFn:(mode:Intent)=>apiOperation('put_api_v1_users_id_record_grants_domain',{params:{id:saved.user_id,domain:saved.domain_id},json:{revision:saved.revision,restore_domain:mode==='restore',rules:mode==='save'?rules:[]}}),onSuccess:data=>{
    client.setQueryData(queryKey(saved.user_id,saved.domain_id),data);
    void client.invalidateQueries({queryKey:['grants',saved.user_id]});
    setIntent(undefined);toast.success('子域授权已更新');
  }});
  const replacement=!saved.restricted&&!noBaseline?'将替换整域'+baseline+'授权。':'';
  const description=intent==='restore'?'将移除全部子域限制，按域名权限上限开放访问。':intent==='deny'?'保存空规则，禁止读取和修改该域的所有记录。':replacement+'将启用 '+rules.length+' 条规则，其余记录不可见。';
  return <div className="grant-body">
    <section className="card">
      <div className="card-header"><h2>主机与记录</h2><Button disabled={rules.length>=128} onClick={addRule}><Plus size={16}/>添加规则</Button></div>
      {!rules.length&&<p className="sub">未设置规则。添加主机并选择允许操作的记录类型。</p>}
      {rules.map((rule,i)=><RuleFields key={i} index={i} domain={domain} rule={rule} hostRef={i===rules.length-1?focusAddedHost:null} remove={()=>setRules(rules.filter((_,j)=>i!==j))} change={next=>setRules(rules.map((item,j)=>i===j?next:item))}/>)}
    </section>
    <section className="card grant-review" aria-label="生效权限预览">
      <div className="card-header"><h2><ShieldCheck size={17}/> 生效权限预览</h2><IconButton label="刷新授权" disabled={change.isPending} onClick={()=>{setRules(saved.rules);refresh();}}><RefreshCw size={16}/></IconButton></div>
      <p>{target}</p>
      <p><Badge tone={saved.restricted?'warning':'neutral'}>{saved.restricted?saved.rules.length?'已限制子域':'已禁止访问':noBaseline?'未授权':'整域'+baseline}</Badge></p>
      {saved.external&&<p>外部身份组决定权限上限，移组后原限制仍保留。</p>}
      {!canRead&&<p className="grant-warning">缺少读取权限。规则会保存，当前不会开放记录。</p>}
      {writeConflict&&<p className="grant-warning">当前权限上限为{baseline}，所选写入动作不会生效。</p>}
      {dirty&&replacement&&<p className="grant-warning">{replacement}</p>}
      {overlap&&<p className="grant-warning">主机和记录类型有重叠。重叠部分按所有匹配规则合并动作。</p>}
      {dirty&&!rules.length&&<p className="grant-warning">空规则将禁止访问全部记录，不会恢复整域访问。</p>}
      {rules.map((r,i)=><div className="grant-summary" key={i}>
        <strong>{names[i]||'待填写主机'}</strong>{r.subtree?' 和所有下级':' 仅此主机'}
        <div>{r.types.join('、')||'待选择记录类型'}</div>
        <div className="sub">{canRead?r.actions.filter(a=>a==='read'||canWrite).map(a=>actions[a]).join('、'):'无生效权限'}</div>
      </div>)}
      <p className="sub">修改授权会使该域的旧设备凭据失效，重新执行批次前需再次提交。</p>
      <div className="actions"><Button disabled={!dirty||change.isPending} onClick={()=>setRules(saved.rules)}>取消修改</Button><Button variant="primary" disabled={!dirty||!valid||change.isPending} onClick={()=>setIntent('save')}>保存授权</Button></div>
      <div className="actions"><Button variant="danger" disabled={change.isPending||saved.restricted&&!saved.rules.length} onClick={()=>setIntent('deny')}>撤销全部记录权限</Button>
        {saved.restricted&&<Button variant="ghost" disabled={change.isPending} onClick={()=>setIntent('restore')}>解除子域限制</Button>}</div>
    </section>
    <Confirm open={!!intent} onClose={()=>{if(!change.isPending){setIntent(undefined);change.reset();}}} title={intent==='restore'?'解除子域限制':intent==='deny'?'撤销全部记录权限':'确认子域授权'} description={target+'。'+description+' 该域已发放的设备凭据将失效。'} pending={change.isPending} error={change.error} onConfirm={()=>intent&&change.mutate(intent)}/>
  </div>;
}

function GrantSelector(){
  const [params,setParams]=useSearchParams();
  const users=useQuery({queryKey:['users'],queryFn:({signal})=>api<List<User>>('/users',{signal})});
  const domains=useQuery({queryKey:['domains','grants'],queryFn:({signal})=>api<List<Domain>>('/domains',{signal})});
  const accounts=useQuery({queryKey:['accounts','record-grants'],queryFn:({signal})=>api<List<Account>>('/accounts',{signal})});
  const candidates=users.data?.items.filter(u=>u.role==='restricted')??[];
  const user=candidates.find(u=>u.id===params.get('user'))??candidates[0];
  const domain=domains.data?.items.find(d=>d.id===params.get('domain'))??domains.data?.items[0];
  const accountNames=new Map(accounts.data?.items.map(a=>[a.id,a.name]));
  const domainLabel=(d:Domain)=>[d.name,d.provider,accountNames.get(d.account_id),d.account_id].filter(Boolean).join(' · ');
  const selected=useQuery({queryKey:queryKey(user?.id??'',domain?.id??''),enabled:!!user&&!!domain,refetchOnWindowFocus:false,queryFn:({signal})=>apiOperation('get_api_v1_users_id_record_grants_domain',{params:{id:user.id,domain:domain!.id},signal})});
  return <LoadingBoundary pending={users.isPending||domains.isPending||accounts.isPending} error={users.error??domains.error??accounts.error} retry={()=>{void users.refetch();void domains.refetch();void accounts.refetch();}}>
    {user&&domain?<>
      <section className="card grant-select">
        <Field label="受限用户" showSelection><select value={user.id} onChange={e=>setParams({user:e.target.value,domain:domain.id})}>{candidates.map(u=><option key={u.id} value={u.id}>{u.username}{u.enabled?'':'（已停用）'}</option>)}</select></Field>
        <Field label="域名与账户" showSelection><select value={domain.id} onChange={e=>setParams({user:user.id,domain:e.target.value})}>{domains.data?.items.map(d=><option key={d.id} value={d.id}>{domainLabel(d)}</option>)}</select></Field>
      </section>
      <LoadingBoundary pending={selected.isPending} error={selected.error} retry={()=>selected.refetch()}>
        {selected.data&&<GrantEditor key={[user.id,domain.id,selected.data.revision].join(':')} saved={selected.data} domain={domain} target={user.username+' · '+domainLabel(domain)} refresh={()=>void selected.refetch()}/>}
      </LoadingBoundary>
    </>:<EmptyState title={user?'暂无可授权的域名':'请先创建受限用户'} action={<Link to={user?'/domains':'/users'}>{user?'前往域名列表':'前往用户与权限'}</Link>}/>}
  </LoadingBoundary>;
}

export default function RecordGrants(){
  const {session,loading}=useAuth();
  if(loading)return <LoadingBoundary pending><div/></LoadingBoundary>;
  if(session?.user.role!=='admin'||session.domain_id)return <EmptyState title="子域授权仅限管理员会话"/>;
  return <div className="record-grants"><PageHeader title="子域授权" description="按托管账户、主机和记录类型限制访问。未匹配的记录默认不可见。" action={<Link to="/users">用户与权限</Link>}/><GrantSelector/></div>;
}

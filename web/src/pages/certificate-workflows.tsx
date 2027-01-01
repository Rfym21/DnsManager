import {useId,useLayoutEffect,useRef,useState} from 'react';
import {useQuery,useMutation} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import {ArrowDown,ArrowUp,Download,GitBranch,Plus,RefreshCw,Trash2} from 'lucide-react';
import type {Schemas} from '../generated/contracts';
import {api,apiOperation,formatTime} from '../lib/api';
import {Badge,Button,Confirm,EmptyState,ErrorState,Field,IconButton,LoadingBoundary,PageHeader} from '../components/ui';
import './certificate-workflows.css';

const kinds={condition:'证书临期',issue:'首次签发',renew:'续期',deploy:'部署',wait:'等待',verify:'线上核验',notify:'通知'};
type Node=Schemas['WorkflowNode'];
type Kind=Node['kind'];
type Resource=Schemas['WorkflowResource'];
type Definition=Schemas['WorkflowDefinition'];
type Version=Schemas['WorkflowVersion'];
type Step=Schemas['WorkflowStep'];
type Run=Schemas['WorkflowRun'];
type Catalog={resources:Resource[];versions:Version[];runs:Run[]};
type Action={title:string;description:string;execute:()=>Promise<unknown>};
const states:Record<string,string>={draft:'草稿',published:'已发布',disabled:'已停用',running:'执行中',held:'手动暂停',paused:'待核对',failed:'失败',blocked:'已阻止',succeeded:'已完成',cancelled:'已取消',prepared:'已登记',waiting:'等待中',pending:'待执行'};
const active=(run:Run)=>!['cancelled','succeeded'].includes(run.state);
const optionsFor=(resources:Resource[],kind:Kind,certID:string)=>resources.filter(r=>kind==='notify'?r.kind==='notification_channels':r.kind==='deployments'&&r.certificate_id===certID);
const reference=(o?:Resource)=>({target_id:o?.id,target_version:o?.version});
const hasTarget=(kind:Kind)=>['verify','deploy','notify'].includes(kind);
const canFail=(kind:Kind)=>['verify','deploy','renew','issue'].includes(kind);
const newNode=(id:number,kind:Kind,next?:number):Node=>({id,kind,next,...(kind==='condition'?{days:30}:kind==='wait'?{seconds:60}:{})});
function distinctResources(resources:Resource[]){
 const counts=new Map<string,number>();
 const key=(resource:Resource)=>resource.kind+'/'+resource.name;
 for(const r of resources)counts.set(key(r),(counts.get(key(r))??0)+1);
 return resources.map(r=>counts.get(key(r))===1?r:{...r,name:r.name+' · '+r.id});
}
function focusInView(target:HTMLElement|null,block:ScrollLogicalPosition='center'){
 target?.focus({preventScroll:true});
 target?.scrollIntoView?.({block,inline:'nearest'});
}
function template(cert:Resource,resources:Resource[],type:string):Definition{
 const [first,second]=optionsFor(resources,'deploy',cert.id);
 const [channel]=optionsFor(resources,'notify',cert.id);
 let nodes:Node[]=[newNode(1,'condition',2),newNode(2,'renew')];
 if(type==='blank')nodes=[newNode(1,'wait')];
 if(type==='issue')nodes=[newNode(1,'issue')];
 if(type==='deploy')nodes=[{...newNode(1,'deploy',2),...reference(first)},{...newNode(2,'verify'),...reference(first)}];
 if(type==='double')nodes=[
  newNode(1,'condition',2),{...newNode(2,'renew',3),on_failure:7},
  {...newNode(3,'deploy',4),...reference(first),on_failure:7},
  {...newNode(4,'deploy',5),...reference(second),on_failure:7},
  {...newNode(5,'verify',6),...reference(first),on_failure:7},
  {...newNode(6,'verify'),...reference(second),on_failure:7},
  {...newNode(7,'notify'),...reference(channel)},
 ];
 return {certificate_id:cert.id,certificate_version:cert.version,nodes};
}
function summarize(n:Node,resources:Resource[]){
 if(n.kind==='condition')return `≤ ${n.days} 天`;
 if(n.kind==='wait')return `${n.seconds} 秒`;
 if(hasTarget(n.kind))return n.target_id?(resources.find(o=>o.id===n.target_id)?.name??n.target_id)+` · v${n.target_version}`:'请选择目标';
 return '当前证书';
}
function WorkflowCanvas({nodes,resources,selected,onSelect}:{nodes:Node[];resources:Resource[];selected:number;onSelect:(id:number)=>void}){
 const marker=useId();
 const edges=nodes.flatMap((n,i)=>(['next','otherwise','on_failure'] as const).flatMap((edge,k)=>{
  const destination=nodes.findIndex(o=>o.id===n[edge]);if(destination<0)return [];
  const y=46+i*90+(k-1)*12,to=46+destination*90;
  const direct=k===0&&destination===i+1;
  const x=226+18*k+5*(i%3);
  const path=direct?`M 100 ${y+43} v 22`:`M 192 ${y} H ${x} V ${to} H 194`;
  return <path key={n.id+edge} d={path} className={edge} markerEnd={`url(#${marker}-${edge})`}/>;
 }));
 return <section className="cw-canvas" aria-label="流程画布">
  <div className="cw-bar"><h3>流程画布</h3><small>选择节点查看参数</small></div>
  <div className="cw-legend"><span>通过 / 命中</span><span>未命中</span><span>失败通知</span></div>
  <div className="cw-scroll"><div className="cw-graph" style={{height:nodes.length*90}}>
   <svg aria-hidden="true" width="100%" height={nodes.length*90} viewBox={'0 0 284 '+nodes.length*90} preserveAspectRatio="none">
    <defs>{['next','otherwise','on_failure'].map(edge=><marker id={marker+'-'+edge} key={edge} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto"><polygon className={edge} points="0,0 8,4 0,8"/></marker>)}</defs>
    {edges}
   </svg>
   {nodes.map((n,i)=><button key={n.id} type="button" style={{top:14+i*90}} aria-pressed={n.id===selected} onClick={()=>onSelect(n.id)}>
    <strong>#{n.id} · {kinds[n.kind]}</strong><span title={summarize(n,resources)}>{summarize(n,resources)}</span>
   </button>)}
  </div></div>
 </section>;
}
function edgeText(n:Node){
 const path=(id?:number)=>id?'#'+id:'结束';
 return (n.kind==='condition'?`命中 → ${path(n.next)} · 未命中 → ${path(n.otherwise)}`:`→ ${path(n.next)}`)+(n.on_failure?' · 失败 → #'+n.on_failure:'');
}
function WorkflowEditor({definition,resources,pending,onChange}:{definition:Definition;resources:Resource[];pending:boolean;onChange?:(nodes:Node[])=>void}){
 const nodes=definition.nodes;
 const [chosen,choose]=useState(nodes[0].id);
 const node=nodes.find(n=>n.id===chosen)??nodes[0];
 const index=nodes.indexOf(node);
 const editor=useRef<HTMLFieldSetElement>(null);
 const nodeType=useRef<HTMLSelectElement>(null);
 const focusNewNode=useRef(false);
 useLayoutEffect(()=>{
  // Scroll the two panes independently so revealing a node never moves the whole page.
  const panes=editor.current?.querySelectorAll<HTMLElement>('.cw-scroll,.cw-sequence ol');
  function revealSelection(){
   panes?.forEach(pane=>{
    const selected=pane.querySelector('button[aria-pressed=true]');
    if(!selected)return;
    const box=selected.getBoundingClientRect();
    const top=pane.getBoundingClientRect().top+pane.clientTop;
    const bottom=top+pane.clientHeight;
    if(box.top<top)pane.scrollTop+=Math.floor(box.top-top);
    else if(box.bottom>bottom)pane.scrollTop+=Math.ceil(box.bottom-bottom);
   });
  }
  revealSelection();
  if(focusNewNode.current){
   focusNewNode.current=false;
   focusInView(nodeType.current,'nearest');
  }
  if(typeof ResizeObserver==='undefined')return;
  const observer=new ResizeObserver(revealSelection);
  panes?.forEach(pane=>observer.observe(pane));
  return ()=>observer.disconnect();
 },[node.id,index,nodes.length]);
 const options=optionsFor(resources,node.kind,definition.certificate_id);
 const update=(n:Node)=>onChange?.(nodes.map(o=>o.id===node.id?n:o));
 const move=(delta:number)=>{
  const other=nodes[index+delta];
  // Keep branch destinations attached to their original numbered slots.
  const replace=(a:Node,b:Node):Node=>({...a,id:b.id,next:b.next,otherwise:a.kind==='condition'?b.otherwise:undefined,on_failure:canFail(a.kind)?b.on_failure:undefined});
  onChange?.(nodes.map((n,i)=>i===index?replace(other,node):i===index+delta?replace(node,other):n));choose(other.id);
 };
 const add=()=>{
  const id=Math.max(...nodes.map(n=>n.id))+1;
  const next=nodes.map(n=>n===node?{...n,next:id}:n);
  focusNewNode.current=true;
  next.splice(index+1,0,newNode(id,'wait',node.next));onChange?.(next);choose(id);
 };
 const remove=()=>{
  const remaining=nodes.filter(n=>n!==node).map(n=>({...n,next:n.next===node.id?node.next:n.next,otherwise:n.otherwise===node.id?node.next:n.otherwise,on_failure:n.on_failure===node.id?undefined:n.on_failure}));
  onChange?.(remaining);choose(remaining[Math.max(0,index-1)].id);
 };
 const edge=(name:'next'|'otherwise'|'on_failure',label:string)=><Field label={label}>
  <select value={node[name]??0} onChange={e=>update({...node,[name]:Number(e.target.value)||undefined})}>
   <option value={0}>{name==='on_failure'?'停止，不通知':'结束'}</option>
   {nodes.filter(n=>n.id!==node.id&&(name!=='on_failure'||n.kind==='notify'&&!n.next)).map(n=><option key={n.id} value={n.id}>#{n.id} {kinds[n.kind]}</option>)}
  </select>
 </Field>;
 return <fieldset className="cw-editor" aria-label="工作流节点" ref={editor} disabled={pending}>
  <WorkflowCanvas nodes={nodes} resources={resources} selected={node.id} onSelect={choose}/>
  <section className="cw-sequence" aria-label="节点列表">
   <div className="cw-bar"><h3>顺序列表 · {nodes.length}</h3>{onChange&&<Button onClick={add} disabled={nodes.length>=64}><Plus size={15}/>在当前节点后添加</Button>}</div>
   <ol>{nodes.map(n=><li key={n.id}><button type="button" aria-pressed={n.id===node.id} onClick={()=>choose(n.id)}>
    <span>#{n.id} {kinds[n.kind]}</span><small>{edgeText(n)}</small>
   </button></li>)}</ol>
   <div className="cw-bar"><h3>#{node.id} 节点参数</h3>{onChange&&<div className="toolbar-group">
    <IconButton label="节点上移" disabled={index===0} onClick={()=>move(-1)}><ArrowUp size={16}/></IconButton>
    <IconButton label="节点下移" disabled={index===nodes.length-1} onClick={()=>move(1)}><ArrowDown size={16}/></IconButton>
    <IconButton label="移除节点" disabled={nodes.length===1} onClick={remove}><Trash2 size={16}/></IconButton>
   </div>}</div>
   {!onChange?<p>{summarize(node,resources)} · {edgeText(node)}</p>:<>
    <div className="cw-fields">
     <Field label="节点类型"><select ref={nodeType} value={node.kind} onChange={e=>update(newNode(node.id,e.target.value as Kind,node.next))}>
      {Object.entries(kinds).map(([key,name])=><option value={key} key={key}>{name}</option>)}
     </select></Field>
     {node.kind==='condition'&&<Field label="剩余天数不超过"><input type="number" min="1" max="365" value={node.days} onChange={e=>update({...node,days:Number(e.target.value)})}/></Field>}
     {node.kind==='wait'&&<Field label="等待秒数"><input type="number" min="1" max="604800" value={node.seconds} onChange={e=>update({...node,seconds:Number(e.target.value)})}/></Field>}
     {hasTarget(node.kind)&&<Field label={node.kind==='notify'?'通知渠道':'部署目标'} showSelection><select value={node.target_id??''} onChange={e=>update({...node,...reference(options.find(o=>o.id===e.target.value))})}>
      <option value="">请选择</option>{options.map(o=><option value={o.id} key={o.id}>{o.name} · v{o.version}</option>)}
     </select></Field>}
     {edge('next',node.kind==='condition'?'命中后':'下一节点')}
     {node.kind==='condition'&&edge('otherwise','未命中后')}
     {canFail(node.kind)&&edge('on_failure','失败时通知')}
    </div>
    {canFail(node.kind)&&<p className="sub">失败分支可指向独立的结束通知节点。结果未知时须先核对原任务。</p>}
    {node.kind==='verify'&&<p className="sub">请先在<Link to={'/certificate-checks?deployment_id='+(node.target_id??'')}>证书核验</Link>启用目标。核验只读取本次部署回执。</p>}
   </>}
  </section>
 </fieldset>;
}
function Steps({steps}:{steps:Step[]}){
 return <ol className="cw-steps">{steps.map((s,i)=><li key={i}>
  <strong>#{s.node_id} {kinds[s.kind]}</strong>
  <span>{s.state==='preview'?'':states[s.state]} {s.message==='queued'?'核验排队中':s.message==='waiting'?'等待核验':s.message==='propagating'?'等待传播':s.message} {s.until&&formatTime(s.until)}</span>
  {s.job_id&&<Link to={'/jobs/'+s.job_id}>查看任务 {s.job_id.slice(0,8)}</Link>}
 </li>)}</ol>;
}

function WorkflowWorkspace({catalog,certificateID,refresh}:{catalog:Catalog;certificateID:string;refresh:()=>Promise<unknown>}){
 const {resources}=catalog;
 const certificate=resources.find(r=>r.id===certificateID&&r.kind==='certificates');
 const versions=catalog.versions.filter(v=>v.certificate_id===certificateID);
 const published=versions.find(v=>v.state==='published');
 const runs=catalog.runs.filter(r=>r.certificate_id===certificateID);
 const busy=runs.some(active);
 const [versionID,setVersionID]=useState(published?.id??versions[0]?.id??'');
 const versionSelect=useRef<HTMLSelectElement>(null);
 const previewTitle=useRef<HTMLHeadingElement>(null);
 const version=versions.find(v=>v.id===versionID);
 const [draft,setDraft]=useState<Definition|undefined>(()=>!version&&certificate?template(certificate,resources,'renew'):undefined);
 const [takeover,setTakeover]=useState<boolean>();
 const [action,setAction]=useState<Action>();
 const [notice,setNotice]=useState('');
 const definition=draft??version?.definition;
 const automatic=!!(definition?.nodes[0]?.kind==='condition'&&(takeover??version?.automatic??false));
 const preview=useMutation({mutationFn:(d:Definition)=>apiOperation('post_api_v1_certificate_workflows_preview',{params:{},json:d})});
 useLayoutEffect(()=>{
  if(preview.data)focusInView(previewTitle.current);
 },[preview.data]);
 const save=useMutation({mutationFn:(d:Definition)=>apiOperation('post_api_v1_certificate_workflows',{params:{},json:d}),onSuccess:async saved=>{
  await refresh();setVersionID(saved.id);setDraft(undefined);setTakeover(undefined);setNotice('草稿 v'+saved.version+' 已保存。');
 }});
 const change=useMutation({mutationFn:(a:Action)=>a.execute(),onSuccess:async(_,a)=>{
  await refresh();setAction(undefined);setNotice(a.title+'已提交。');setTakeover(undefined);preview.reset();
 }});
 const pending=save.isPending||change.isPending||preview.isPending;
 function edit(d?:Definition){setDraft(d);setTakeover(undefined);setNotice('');preview.reset();save.reset()}
 function select(id:string){setVersionID(id);edit()}
 function copy(){
  if(!certificate||!definition)return;
  edit({certificate_id:certificate.id,certificate_version:certificate.version,nodes:definition.nodes.map(n=>{
   const current=resources.find(o=>o.id===n.target_id);return current?{...n,...reference(current)}:n;
  })});
 }
 function confirm(title:string,description:string,execute:Action['execute']){
  change.reset();
  setAction({title,description:'当前证书为“'+(certificate?.name??certificateID)+'”。'+description,execute});
 }
 function publish(v:Version){
  const title=v.state==='disabled'?'切换到此版本':v.state==='published'?'切换调度方式':'发布版本';
  const owner=automatic?'工作流将接管这张证书的续期和所有关联目标的自动部署，仅执行流程中列出的节点。':'原有续期及自动部署配置继续生效，工作流只能手动执行。';
  confirm(title,'启用 v'+v.version+'，其他已发布版本将停用。'+owner,()=>apiOperation('post_api_v1_certificate_workflows_id_publish',{params:{id:v.id},json:{revision:v.revision,automatic}}));
 }
 function run(v:Version){
  const request_id=Array.from(crypto.getRandomValues(new Uint8Array(16)),x=>x.toString(16).padStart(2,'0')).join('');
  confirm('执行工作流','立即执行 v'+v.version+'。可能创建付费订单、向目标提交证书或发送通知。',()=>apiOperation('post_api_v1_certificate_workflows_id_run',{params:{id:v.id},json:{revision:v.revision,request_id}}));
 }
 return <>
  <section className="cw-panel">
   <div className="cw-bar"><h2>流程版本</h2><Badge tone={published?.automatic?'success':'neutral'}>{published?.automatic?'工作流自动接管 · v'+published.version:'原有调度'}</Badge></div>
   <div className="cw-fields">
    <Field label="查看版本"><select ref={versionSelect} disabled={pending||versions.length===0} value={versionID} onChange={e=>select(e.target.value)}>
     {!versions.length&&<option value="">尚未保存</option>}
     {versions.map(v=><option key={v.id} value={v.id}>v{v.version} · {states[v.state]} · {formatTime(v.created_at)}</option>)}
    </select></Field>
    {certificate&&<Field label="从模板新建"><select disabled={pending} value="" onChange={e=>edit(template(certificate,resources,e.target.value))}>
     <option value="" disabled>选择模板替换编辑内容</option><option value="renew">临期续期</option><option value="issue">首次签发</option><option value="deploy">部署与核验</option><option value="double">双目标部署、核验与失败通知</option><option value="blank">自定义流程</option>
    </select></Field>}
   </div>
   {!certificate&&<p className="sub">证书已停用或移除，仍可查阅历史版本和执行记录。</p>}
   {definition&&<>
    <div className="cw-bar"><h3>{draft?'编辑新草稿':'v'+version?.version+' · '+states[version?.state??'']} · 证书配置 v{definition.certificate_version}</h3>
     <div className="toolbar-group">
      {draft&&version&&<Button disabled={pending} onClick={()=>edit()}>放弃编辑</Button>}
      {version&&!draft&&certificate&&<Button disabled={pending} onClick={copy}>复制并编辑</Button>}
      <a href={'data:application/json;charset=utf-8,'+encodeURIComponent(JSON.stringify(definition,null,2))} download={'workflow-'+certificateID+'.json'}><Download size={14} aria-hidden="true"/> 导出定义</a>
     </div>
    </div>
    <WorkflowEditor key={(draft?'edit':'view')+versionID} resources={resources} definition={definition} pending={pending} onChange={draft?nodes=>edit({...draft,nodes}):undefined}/>
    <div className="cw-bar">
     <div className="toolbar-group">
      {certificate&&<Button pending={preview.isPending} disabled={pending} onClick={()=>preview.mutate(definition)}>试跑并比较</Button>}
      {draft&&<Button variant="primary" pending={save.isPending} disabled={pending} onClick={()=>save.mutate(draft)}>保存新草稿</Button>}
      {version&&!draft&&<>
       {certificate&&version.state==='published'&&<Button variant="primary" disabled={pending||busy} onClick={()=>run(version)}>立即执行</Button>}
       {certificate&&version.state!=='published'&&<Button variant="primary" disabled={pending||busy} onClick={()=>publish(version)}>{version.state==='disabled'?'切换到此版本':'发布版本'}</Button>}
       {version.state!=='disabled'&&<Button disabled={pending||busy} onClick={()=>confirm('停用版本',version.state==='published'?'停用 v'+version.version+'，恢复证书和关联目标的原有调度配置。':'停用此草稿，保留定义和版本号。',()=>apiOperation('post_api_v1_certificate_workflows_id_disable',{params:{id:version.id},json:{revision:version.revision}}))}>停用版本</Button>}
      </>}
     </div>
     {version&&!draft&&certificate&&definition.nodes[0].kind==='condition'&&<div className="toolbar-group">
      <label className="check-field"><input type="checkbox" checked={automatic} disabled={pending||busy} onChange={e=>setTakeover(e.target.checked)}/>自动接管原有调度</label>
      {version.state==='published'&&automatic!==version.automatic&&<Button disabled={busy||pending} onClick={()=>publish(version)}>切换调度方式</Button>}
     </div>}
    </div>
    <p className="sub">试跑按当前证书和外部操作成功的假设预览，不下单、不部署、不通知。以临期条件开头的版本可按证书接管调度。</p>
    {busy&&<p className="sub">已有未结束的执行。完成或取消后才能切换调度、发布或重新执行。</p>}
    {preview.data&&<div className="cw-preview" aria-live="polite"><h3 ref={previewTitle} tabIndex={-1}>试跑顺序</h3><p>{certificate?.name??certificateID}</p><Steps steps={preview.data.steps??[]}/><h3>与当前发布版本相比</h3><p>{preview.data.changes?.join('、')||'节点和资源版本未变更'}</p></div>}
    {(preview.error||save.error)&&<ErrorState inline error={preview.error??save.error}/>}
    {notice&&<p role="status">{notice}</p>}
   </>}
  </section>
  <section className="cw-panel"><h2>执行记录</h2>
   {!runs.length&&<p className="sub">尚未执行此证书的工作流。</p>}
   {runs.map(r=><article className="cw-run" key={r.id}>
    <div className="cw-bar"><div className="toolbar-group">
     <Badge tone={r.state==='succeeded'?'success':r.state==='running'?'neutral':'warning'}>{states[r.state]}</Badge>
     <Button disabled={pending} onClick={()=>{select(r.workflow_id);focusInView(versionSelect.current)}}>查看 v{r.version}</Button><small>{formatTime(r.created_at)}</small>
    </div>
    <div className="toolbar-group">
     {r.state==='running'&&<Button disabled={pending} onClick={()=>confirm('暂停执行','在当前检查点暂停。若写入任务正在进行，请等它结束后重试。等待计时和只读核验会继续。',()=>api('/certificate-workflow-runs/'+r.id+'/pause',{method:'POST',json:{revision:r.revision}}))}>暂停执行</Button>}
     {['held','paused','failed'].includes(r.state)&&<Button disabled={pending} onClick={()=>confirm('从当前节点恢复','已确认的目标不会重发。未知部署需先核对。核验失败时仅重查当前目标。',()=>apiOperation('post_api_v1_certificate_workflow_runs_id_resume',{params:{id:r.id},json:{revision:r.revision}}))}>从当前节点恢复</Button>}
     {active(r)&&<Button disabled={pending} onClick={()=>confirm('取消执行','停止后续节点并请求取消当前写入任务。已完成的外部变更会保留。',()=>apiOperation('post_api_v1_certificate_workflow_runs_id_cancel',{params:{id:r.id},json:{revision:r.revision}}))}>取消执行</Button>}
    </div></div>
    <p className="sub mono">{r.id}{active(r)&&' · 当前节点 #'+r.current}</p><Steps steps={r.steps??[]}/>
   </article>)}
  </section>
  <Confirm open={!!action} title={action?.title??''} description={action?.description??''} pending={change.isPending} error={change.error} onClose={()=>!change.isPending&&setAction(undefined)} onConfirm={()=>action&&change.mutate(action)}/>
 </>;
}

export default function CertificateWorkflowsPage(){
 const [chosen,setChosen]=useState('');
 const query=useQuery({queryKey:['certificate-workflows'],queryFn:async({signal}):Promise<Catalog>=>{const data=await apiOperation('get_api_v1_certificate_workflows',{params:{},signal});return {resources:data.resources??[],versions:data.versions??[],runs:data.runs??[]}},refetchInterval:q=>q.state.data?.runs.some(active)?5000:30000});
 const catalog=query.data&&{...query.data,resources:distinctResources(query.data.resources)};
 const names=new Map(catalog?.resources.filter(o=>o.kind==='certificates').map(o=>[o.id,o.name]));
 catalog?.versions.forEach(v=>{if(!names.has(v.certificate_id))names.set(v.certificate_id,'历史证书 · '+v.certificate_id)});
 const certificateID=names.has(chosen)?chosen:[...names.keys()][0];
 return <div className="cw-page">
  <PageHeader title="证书工作流" description="按证书编排签发、部署、核验和通知。每次执行都保留独立版本和节点记录。" action={<Button pending={query.isFetching} onClick={()=>query.refetch()}><RefreshCw size={16}/>刷新</Button>}/>
  <LoadingBoundary pending={query.isPending} error={query.error} retry={()=>query.refetch()}>
   {catalog&&!query.error&&(certificateID?<>
    <section className="cw-picker"><GitBranch size={19} aria-hidden="true"/><Field label="关联证书" showSelection><select value={certificateID} onChange={e=>setChosen(e.target.value)}>{[...names].map(([id,name])=><option key={id} value={id}>{name}</option>)}</select></Field><Link to="/objects/certificates">管理证书</Link></section>
    <WorkflowWorkspace key={certificateID} catalog={catalog} certificateID={certificateID} refresh={query.refetch}/>
   </>:<EmptyState title="还没有可用的证书" description="先创建或启用一张证书，再按版本编排工作流。" action={<Link to="/objects/certificates">管理证书</Link>}/>) }
  </LoadingBoundary>
 </div>;
}

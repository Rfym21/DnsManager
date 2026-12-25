import {useState} from 'react';
import {ChevronDown,ChevronRight} from 'lucide-react';
import {Badge,Button,EmptyState,PageHeader} from '../components/ui';
import {useAuth} from '../lib/context';
import catalog from '../generated/platform-evidence.json';
import './platform-evidence.css';

type Evidence={date:string;version:string;source:string};
type Operation={id:string;name:string;mock?:Evidence;read?:Evidence;write?:Evidence};
type Platform={kind:string;id:string;name:string;note?:string;operations:Operation[]};
const platforms:Platform[]=catalog.platforms;
const kinds=[['dns','DNS 解析'],['deploy','证书部署'],['mcp','MCP 工具']];
const levels=[['mock','模拟测试'],['read','真实只读'],['write','真实写入']] as const;

function EvidenceCell({item,label}:{item?:Evidence;label:string}){
  return <td>
    <span className="evidence-label">{label}</span>
    {item?<div>
      <span className="evidence-date">{item.date} · v{item.version}</span>
      <span className="sub">{item.source.split('#')[0]}</span>
      {item.source.includes('#')&&<span>{item.source.split('#')[1]}</span>}
    </div>:<span className="sub">未验证</span>}
  </td>;
}

function PlatformRow({platform:p}:{platform:Platform}){
  const [open,setOpen]=useState(false);
  const mock=p.operations.filter(o=>o.mock).length;
  const live=p.operations.filter(o=>o.read||o.write).length;
  const label=p.name===p.id?p.id:p.name+' '+p.id;
  return <section className="evidence-row">
    <button type="button" className="evidence-summary" aria-expanded={open} onClick={()=>setOpen(!open)}>
      {open?<ChevronDown size={16}/>:<ChevronRight size={16}/>}
      <span><strong>{p.name}</strong> {p.name!==p.id&&<span className="sub">{p.id}</span>}
        {p.note&&<small>{p.note}</small>}
      </span>
      <span className="toolbar-group">
        <span className="sub">{p.operations.length} 项声明</span>
        <Badge tone={mock?'success':'neutral'}>模拟 {mock}</Badge>
        <Badge tone={live?'success':'neutral'}>真实联调 {live}</Badge>
      </span>
    </button>
    {open&&<table aria-label={label+' 操作证据'}>
      <thead><tr><th scope="col">声明操作</th>{levels.map(([key,text])=><th scope="col" key={key}>{text}</th>)}</tr></thead>
      <tbody>{p.operations.map(o=><tr key={o.id}>
        <th scope="row">{o.name}{o.id!==o.name&&<small>{o.id}</small>}</th>
        {levels.map(([key,text])=><EvidenceCell key={key} item={o[key]} label={text}/>)}
      </tr>)}</tbody>
    </table>}
  </section>;
}

export default function PlatformEvidencePage(){
  const {session}=useAuth();
  const [kind,setKind]=useState('dns');
  const [query,setQuery]=useState('');
  const [level,setLevel]=useState('');
  if(session?.user.role!=='admin'||session.domain_id)return <EmptyState title="此页面需要管理员权限"/>;

  function reset(){setQuery('');setLevel('');}
  const terms=query.toLowerCase().trim().split(/\s+/);
  const matches=platforms.filter(p=>p.kind===kind).map(p=>({...p,operations:p.operations.filter(o=>{
    const search=[p.name,p.id,p.note,o.name,o.id,o.mock?.source,o.read?.source,o.write?.source].join(' ').toLowerCase();
    if(!terms.every(t=>search.includes(t)))return false;
    if(level==='unverified')return !o.mock&&!o.read&&!o.write;
    return !level||levels.some(([key])=>key===level&&o[key]);
  })})).filter(p=>p.operations.length);
  const count=matches.reduce((sum,p)=>sum+p.operations.length,0);
  return <>
    <PageHeader title="平台能力" description={'声明核对日期 '+catalog.date+' · v'+catalog.version+'。展开条目查看各项操作的验证日期、版本和依据。'}/>
    <div className="platform-evidence">
      <div className="toolbar">
        <div className="toolbar-group" role="group" aria-label="能力类别">
          {kinds.map(([key,name])=><Button key={key} aria-pressed={kind===key} variant={kind===key?'primary':'secondary'} onClick={()=>{setKind(key);reset();}}>
            {name} {platforms.filter(p=>p.kind===key).length}
          </Button>)}
        </div>
        <div className="toolbar-group">
          <input className="search" type="search" aria-label="搜索平台或操作" placeholder="搜索平台、操作或测试名称" value={query} onChange={e=>setQuery(e.target.value)}/>
          <select aria-label="验证等级" value={level} onChange={e=>setLevel(e.target.value)}>
            <option value="">全部操作</option>
            <option value="unverified">未验证</option>
            {levels.map(([key,name])=><option key={key} value={key}>{name}</option>)}
          </select>
        </div>
      </div>
      <div className="evidence-info sub">
        <span role="status">{matches.length} 个{kind==='mcp'?'工具':'平台'} · {count} 项操作</span>
        <span>模拟测试仅覆盖隔离样本。未验证表示暂无该等级的证据。</span>
      </div>
      <div className="table-card">
        {matches.map(p=><PlatformRow key={p.kind+'/'+p.id} platform={p}/>)}
        {!matches.length&&<EmptyState title="没有匹配的操作" description="可切换验证等级或输入其他关键词。" action={<Button onClick={reset}>清除筛选</Button>}/>}
      </div>
    </div>
  </>;
}

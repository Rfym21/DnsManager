import {useBatchRisk} from '../components/batch-risk';
import {ChangeByName} from '../components/change-by-name';
import {domainLabels} from '../lib/domain-labels';
import {supportsAlias} from '../lib/batch-capabilities';
import {useMemo,useRef,useState} from 'react';
import {useQuery,useMutation} from '@tanstack/react-query';
import {Link,useNavigate,useSearchParams} from 'react-router-dom';
import {FileUp,Search} from 'lucide-react';
import {api} from '../lib/api';
import {SmartRecords} from '../components/smart-records';
import {parseRecordImport} from '../lib/records';
import {readRecordFile,validateBatchIDs} from '../lib/record-files';
import type {DNSRecord,Domain,Job,List,RecordList} from '../lib/types';
import {SearchBatch} from '../components/search-batch';
import {useAuth} from '../lib/context';
import {Badge,Button,EmptyState,ErrorState,Field,PageHeader,Pagination} from '../components/ui';
import './tools.css';

interface ImportNotice{row:number;code:string;message:string;}
interface ExcelPreview{items:(DNSRecord&{source_row:number;valid:boolean;line_name:string;line_fallback:boolean})[];issues:ImportNotice[];warnings:ImportNotice[];source:{filename:string;sheet:string;domain_id:string;domain_name:string;rows:number};}
const previewPageSize=50;

export function ToolsPage(){
 const navigate=useNavigate();
 const{session}=useAuth();
 const[params]=useSearchParams();
 const domains=useQuery({queryKey:['domains','tools'],queryFn:({signal})=>api<List<Domain>>('/domains',{signal})});
 const[selected,setSelected]=useState<string[]>(params.get('domain_id')?[params.get('domain_id')!]:[]);
 const[text,setText]=useState('');
 const[excel,setExcel]=useState<ExcelPreview>();
 const[reading,setReading]=useState(false);
 const[importDomain,setImportDomain]=useState('');
 const readGeneration=useRef(0);
 const[upload,setUpload]=useState<File>();
 const[searchNotice,setSearchNotice]=useState('');
 const[parsed,setParsed]=useState<DNSRecord[]>([]);
 const[error,setError]=useState<unknown>();
 const[tab,setTab]=useState('import');
 const[keyword,setKeyword]=useState('');
 const[results,setResults]=useState<{domain:Domain;records:DNSRecord[];error?:Error}[]>([]);
 const[searching,setSearching]=useState(false);
 const[operation,setOperation]=useState('create');
 const labels=useMemo(()=>domainLabels(domains.data?.items??[]),[domains.data?.items]);
 const {confirmRisk,riskDialog}=useBatchRisk(labels);
 const [previewPage,setPreviewPage]=useState(1);
 const previewStart=useRef<HTMLHeadingElement>(null);
 const previewRows=excel?.items??parsed;
 const offset=(previewPage-1)*previewPageSize;
 const targets=excel?[labels.get(excel.source.domain_id)??excel.source.domain_name]:selected.map(id=>labels.get(id)??id);
 const writableDomains=domains.data?.items.filter(d=>d.permissions?.includes('dns:write')??true)??[];
 const excelTargetValid=!!importDomain&&excel?.source.domain_id===importDomain&&writableDomains.some(d=>d.id===importDomain);
 const submit=useMutation({mutationFn:()=>{
  if(reading||excel&&(!excelTargetValid||operation!=='create'))throw new Error('请重新选择 Excel 导入目标域名并校验');
  const domainIDs=excel?[importDomain]:selected;
  validateBatchIDs(parsed,operation,domainIDs.length);
  return confirmRisk(risk_confirmation=>api<{job:Job}>('/record-batches',{method:'POST',json:{risk_confirmation,domain_ids:domainIDs,records:parsed,operation}}));
 },onSuccess:r=>navigate('/jobs/'+r.job.id),onError:setError});
 function resetPreview(){
  const generation=++readGeneration.current;
  setReading(false);
  setExcel(undefined);
  setParsed([]);
  setPreviewPage(1);
  setError(undefined);
  return generation;
 }
 async function readFile(file:File,domainId=importDomain){
  const generation=resetPreview();
  const isExcel=/\.xlsx?$/i.test(file.name);
  if(file.size>2*1024*1024){setUpload(undefined);setError(new Error('文件不可超过 2MB'));return;}
  setUpload(isExcel?file:undefined);
  if(isExcel){
   setOperation('create');
   if(!domainId){setError(new Error('请先选择 Excel 导入目标域名'));return;}
  }
  setReading(true);
  try{
   if(!isExcel){
    const contents=await readRecordFile(file);
    if(generation===readGeneration.current)setText(contents);
    return;
   }
   const body=new FormData();
   body.set('file',file);
   body.set('domain_id',domainId);
   const result=await api<ExcelPreview>('/record-imports/preview',{method:'POST',body});
   if(generation!==readGeneration.current)return;
   if(result.source.domain_id!==domainId)throw new Error('预览与导入目标域名不一致，请重新校验');
   setExcel(result);
   setParsed(result.items.filter(i=>i.valid).map(i=>({
    name:i.name,type:i.type,value:i.value,values:i.values,ttl:i.ttl,enabled:i.enabled,proxied:i.proxied,
    line:i.line,priority:i.priority,weight:i.weight,remark:i.remark,
   })));
   setText('');
  }catch(error){if(generation===readGeneration.current)setError(error);}
  finally{if(generation===readGeneration.current)setReading(false);}
 }
 async function search(){
  setSearchNotice('');
  setSearching(true);
  setResults([]);
  const values=await Promise.all((domains.data?.items??[]).filter(d=>selected.includes(d.id)).map(async domain=>{
   try{
    const records:DNSRecord[]=[];
    for(let page=1;page<=100;page++){
     const response=await api<RecordList>(`/domains/${domain.id}/records?search=${encodeURIComponent(keyword)}&page=${page}&page_size=100`);
     records.push(...response.items);
     const total=response.pagination?.total;
     if(!response.items.length||total!==undefined&&records.length>=total||response.items.length<100)break;
     if(page===100)setSearchNotice('部分域名达到 10000 条搜索上限，请缩小搜索范围');
    }
    return{domain,records};
   }catch(error){return{domain,records:[],error:error instanceof Error?error:new Error('操作未完成，请重试')};}
  }));
  setResults(values);
  setSearching(false);
 }
 function previewText(){
  setPreviewPage(1);
  try{
   const rows=parseRecordImport(text);
   validateBatchIDs(rows,operation,selected.length);
   if(['create','update'].includes(operation)&&rows.some(row=>row.type==='ALIAS')&&domains.data?.items.some(d=>selected.includes(d.id)&&!supportsAlias(d.provider)))throw new Error('所选域名包含不支持 ALIAS 记录的平台');
   setParsed(rows);
   setError(undefined);
  }catch(error){setError(error);setParsed([]);}
 }

 return <>
  {riskDialog}
  <PageHeader title="批量工具" description="先选择明确范围，校验记录并查看差异，再提交可恢复任务。" action={session&&!session.domain_id&&session.user.role!=='domain'&&<Link className="btn" to={'/dns-plans'+(params.get('domain_id')?'?source_domain_id='+encodeURIComponent(params.get('domain_id')!):'')}>跨云对照</Link>}/>
  <ChangeByName domains={writableDomains} labels={labels}/>
  <SmartRecords domains={writableDomains} labels={labels} initialDomain={params.get('domain_id')??''}/>
  <div className="tabs">
   <button className={tab==='import'?'tab active':'tab'} onClick={()=>setTab('import')}>导入与批量变更</button>
   <button className={tab==='search'?'tab active':'tab'} onClick={()=>setTab('search')}>跨域名搜索</button>
  </div>
  <section className="card">
   <h2>1. 选择域名范围</h2>
   <p>当前选择 {selected.length} 个域名。批量操作仅作用于明确勾选的域名。</p>
   {domains.isError&&<ErrorState inline error={domains.error}/>}
   <div style={{display:'flex',gap:16,flexWrap:'wrap',marginTop:16}}>
    {domains.data?.items.map(d=><label className="check-field" key={d.id}>
     <input type="checkbox" checked={selected.includes(d.id)} onChange={e=>setSelected(e.target.checked?[...selected,d.id]:selected.filter(id=>id!==d.id))}/>
     <span className="mono">{labels.get(d.id)??d.name}</span>
    </label>)}
   </div>
  </section>
  {tab==='search'?<section className="card">
   <h2>2. 搜索主机或记录值</h2>
   <div className="toolbar" style={{marginTop:18}}>
    <input className="search" value={keyword} onChange={e=>setKeyword(e.target.value)} placeholder="搜索内容" aria-label="跨域名搜索内容"/>
    <Button variant="primary" pending={searching} disabled={!selected.length} onClick={search}><Search size={16}/>搜索已选域名</Button>
   </div>
   {searchNotice&&<p role="status">{searchNotice}</p>}
   {results.map(result=><div key={result.domain.id} style={{marginTop:18}}>
    {result.records.length?<SearchBatch domain={result.domain} displayName={labels.get(result.domain.id)} records={result.records} canWrite={session?.user.role==='admin'||result.domain.permissions?.includes('dns:write')===true||session?.domain_id===result.domain.id}/>:<>
     <h3 className="mono">{labels.get(result.domain.id)??result.domain.name}</h3>
     {result.error?<ErrorState inline error={result.error}/>:<EmptyState title="没有匹配记录"/>}
    </>}
   </div>)}
  </section>:<>
   <section className="card">
    <h2>2. 导入并校验</h2>
    <p>支持 .xls/.xlsx 首个工作表、JSON 数组或 Tab 分隔的主机、类型、值、TTL、优先级。Excel 支持中英文字段、线路匹配和 MX 优先级；根 NS/SOA 自动跳过。</p>
    <Field label="Excel 导入目标域名" showSelection help="Excel 的线路和最小 TTL 按此平台校验；只对这个域名提交。">
     <select value={importDomain} onChange={e=>{
      const id=e.target.value;
      setImportDomain(id);
      if(upload)void readFile(upload,id);
     }}>
      <option value="">选择域名</option>
      {writableDomains.map(d=><option key={d.id} value={d.id}>{labels.get(d.id)??d.name}</option>)}
     </select>
    </Field>
    <div className="toolbar" style={{marginTop:18}}>
     <select aria-label="批量操作" disabled={reading||!!excel} value={operation} onChange={e=>setOperation(e.target.value)}>
      {[['create','新增记录'],['update','修改记录'],['delete','删除记录'],['enable','启用记录'],['disable','暂停记录'],['remark','修改备注']].map(([op,label])=><option key={op} value={op}>{label}</option>)}
     </select>
     <label className="btn tools-file-button">
      <FileUp size={16}/>读取文件
      <input type="file" accept=".json,.txt,.tsv,.csv,.zone,.bind,.xls,.xlsx" disabled={reading} className="sr-only" onChange={e=>{
       const file=e.target.files?.[0];
       e.target.value='';
       if(file)void readFile(file);
      }}/>
     </label>
    </div>
    {reading&&<p role="status">{upload?'正在读取首个工作表并校验平台能力…':'正在读取文件…'}</p>}
    {excel&&<div className="change-preview">
     <strong>{excel.source.filename} · {excel.source.sheet}</strong>
     <p>{targets[0]} · {excel.source.rows} 行，{parsed.length} 条可导入，{excel.issues.length} 项错误，{excel.warnings.length} 项提醒。</p>
    </div>}
    <Field label="记录内容">
     <textarea rows={10} className="mono" value={text} onChange={e=>{resetPreview();setUpload(undefined);setText(e.target.value);}} placeholder={'[{"name":"www","type":"A","value":"192.0.2.10","ttl":300}]'}/>
    </Field>
    {!!error&&<ErrorState inline error={error}/>}
    <Button disabled={reading||!!excel} onClick={previewText}>校验并预览</Button>
   </section>
   {(parsed.length>0||!!excel)&&<section className="card">
    <div className="card-header">
     <h2 ref={previewStart} tabIndex={-1}>3. 确认范围与变更</h2>
     <Badge>{targets.length} 个域名 × {parsed.length} 条记录</Badge>
    </div>
    {targets.length>0&&<div className="tools-import-targets">
     {targets.length>3?<details><summary>查看全部 {targets.length} 个目标域名</summary><p className="mono">{targets.join('、')}</p></details>:<p className="mono">目标域名 {targets.join('、')}</p>}
    </div>}
    <div className="table-scroll">
     <table className="responsive-table">
      <thead><tr><th>类型</th><th>主机</th><th>值</th><th>TTL</th><th>线路 / MX</th><th>状态</th><th>校验</th></tr></thead>
      <tbody>{previewRows.slice(offset,offset+previewPageSize).map((r,i)=><tr key={offset+i}>
       <td className="row-title">{r.type}</td>
       <td className="mono" data-label="主机">{r.name}</td>
       <td className="mono record-value" data-label="值">{r.values?.length?r.values.map((value,index)=><div key={index}>{value}</div>):r.value}</td>
       <td data-label="TTL">{r.ttl===1?'自动':r.ttl}</td>
       <td data-label="线路 / MX">{'line_name' in r?String(r.line_name):r.line??'default'}{r.priority!==undefined&&<span className="cell-secondary">MX {r.priority}</span>}</td>
       <td data-label="状态">{r.enabled?'已启用':'已暂停'}{r.proxied&&<span className="cell-secondary">平台代理</span>}</td>
       <td data-label="校验">{'valid' in r&&r.valid===false?<span className="field-error">第 {String('source_row' in r?r.source_row:offset+i+1)} 行有错误</span>:<Badge tone="success">可导入</Badge>}</td>
      </tr>)}</tbody>
     </table>
    </div>
    {previewRows.length>previewPageSize&&<Pagination page={previewPage} total={previewRows.length} pageSize={previewPageSize} onPage={setPreviewPage} startRef={previewStart}/>}
    {excel&&<div className="import-notices">
     {excel.issues.map((issue,i)=><p className="field-error" key={i}>第 {issue.row} 行 · {issue.message}</p>)}
     {excel.warnings.map((notice,i)=><p key={i}>第 {notice.row} 行 · {notice.message}</p>)}
    </div>}
    <p>执行后逐条显示成功、失败、结果未知或跳过。外部写入不会提前展示成功。</p>
    <div className="form-actions">
     <Button variant="primary" pending={submit.isPending} disabled={reading||!parsed.length||(excel?!excelTargetValid:!selected.length)} onClick={()=>submit.mutate()}>提交 {targets.length*parsed.length} 项变更</Button>
    </div>
   </section>}
  </>}
 </>;
}

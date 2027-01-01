import {useRef,useState,type FormEvent} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {Download,Plus,Upload} from 'lucide-react';
import {toast} from 'sonner';
import {apiOperation,queryString} from '../lib/api';
import {billHeaders,downloadBillFile,readBillFile,type AssetItem,type BillInput,type BillItem,type Preview,type Report} from '../lib/asset-bills';
import {Button,Drawer,EmptyState,ErrorState,Field,LoadingBoundary,Pagination} from '../components/ui';

const emptyFilters={month:'',registrar:'',currency:''};
const pageSize=25;
const billKey=(v:BillInput)=>[v.name,v.period_start,v.period_end,v.currency].join('/');

function newBill(v:AssetItem):BillInput{
  return {name:v.name,registrar:v.registrar,period_start:'',period_end:'',due_date:v.expires_on,
    currency:v.currency,due:'',paid:'0',refund:'0',remind_on:'',version:0};
}
function editBill(v:BillItem):BillInput{
  const {name,registrar,period_start,period_end,due_date,currency,due,paid,refund,remind_on,version}=v;
  return {name,registrar,period_start,period_end,due_date,currency,due,paid,refund,remind_on,version};
}
function reminderStatus(v:BillItem){
  if(v.reminded)return '已生成提醒';
  if(!v.remind_on)return '—';
  if(BigInt(v.paid.replace('.',''))>=BigInt(v.due.replace('.','')))return '已付清';
  return v.remind_on;
}

export function AssetBills({assets,initial,clearInitial,user}:{assets:AssetItem[];initial?:AssetItem;clearInitial:()=>void;user:string}){
  const client=useQueryClient();
  const [editing,setEditing]=useState<BillInput|'import'|undefined>(()=>initial?newBill(initial):undefined);
  const [page,setPage]=useState(1);
  const startRef=useRef<HTMLTableElement>(null);
  const [fields,setFields]=useState(emptyFilters);
  const [filters,setFilters]=useState(emptyFilters);
  const params=queryString(filters);
  const query=useQuery({queryKey:['assets',user,'bills',params],gcTime:0,queryFn:({signal})=>apiOperation('get_api_v1_assets_bills',{params:{},query:filters,signal})});
  const download=useMutation({mutationFn:async()=>{
    const file=await apiOperation('get_api_v1_assets_bills_export',{params:{},query:filters});
    downloadBillFile(file);
  }});
  const items=query.data?.items??[];
  const current=Math.min(page,Math.max(1,Math.ceil(items.length/pageSize)));
  function close(){setEditing(undefined);clearInitial();}
  function apply(next:typeof fields){setFields(next);setFilters(next);setPage(1);download.reset();}
  return <>
    <div className="toolbar asset-tools">
      <form className="toolbar-group asset-filters" onSubmit={e=>{e.preventDefault();apply(fields);}}>
        <Field label="应付月份"><input type="month" value={fields.month} onChange={e=>setFields({...fields,month:e.target.value})}/></Field>
        <Field label="账单注册商"><input value={fields.registrar} list="asset-registrars" placeholder="全部注册商" onChange={e=>setFields({...fields,registrar:e.target.value})}/></Field>
        <datalist id="asset-registrars">{[...new Set(assets.map(a=>a.registrar))].map(v=><option key={v} value={v}/>)}</datalist>
        <Field label="账单币种"><input value={fields.currency} maxLength={3} size={6} placeholder="全部" onChange={e=>setFields({...fields,currency:e.target.value.toUpperCase()})}/></Field>
        <Button type="submit">筛选</Button><Button variant="ghost" onClick={()=>apply(emptyFilters)}>清除</Button>
      </form>
      <div className="toolbar-group">
        <Button disabled={!items.length||!!query.error||queryString(fields)!==params} pending={download.isPending} onClick={()=>download.mutate()}><Download size={16}/>导出 XLSX</Button>
        <Button disabled={!assets.length} onClick={()=>setEditing('import')}><Upload size={16}/>批量导入</Button>
        <Button disabled={!assets.length} variant="primary" onClick={()=>setEditing(newBill(assets[0]))}><Plus size={16}/>登记账单</Button>
      </div>
    </div>
    {download.error&&<ErrorState error={download.error} inline/>}
    <LoadingBoundary pending={query.isPending} error={query.error} retry={()=>query.refetch()}>
      {query.data&&!query.error&&(items.length?<>
        <BillTotals totals={query.data.totals}/>
        <div className="table-card"><div className="table-scroll"><table ref={startRef} tabIndex={-1} className="responsive-table bill-table" aria-label="账单明细">
          <thead><tr><th>注册域 / 注册商</th><th>账期</th><th>应付日</th><th>币种</th><th>应付</th><th>实付</th><th>退款</th><th>净支出</th><th>提醒</th><th>操作</th></tr></thead>
          <tbody>{items.slice((current-1)*pageSize,current*pageSize).map(v=><tr key={billKey(v)}>
            <td className="row-title"><strong>{v.name}</strong><span className="cell-secondary">{v.registrar}</span></td><td data-label="账期">{v.period_start}<span className="cell-secondary">至 {v.period_end}</span></td>
            <td data-label="应付日">{v.due_date}</td><td data-label="币种">{v.currency}</td><td data-label="应付">{v.due}</td><td data-label="实付">{v.paid}</td><td data-label="退款">{v.refund}</td><td data-label="净支出"><strong>{v.net}</strong></td><td data-label="提醒">{reminderStatus(v)}</td>
            <td className="row-actions"><Button onClick={()=>setEditing(editBill(v))}>更新账单</Button></td>
          </tr>)}</tbody>
        </table></div>
        <Pagination page={current} total={items.length} pageSize={pageSize} onPage={setPage} startRef={startRef}/></div>
      </>:<EmptyState title={params?'没有匹配的账单':'还没有续费账单'} description={params?'可清除筛选并核对应付月份。':assets.length?'登记一笔续费费用，或导入已有账单。':'请先在「域名资产」中确认资料。'}/>) }
    </LoadingBoundary>
    {editing&&<BillEditor input={editing} assets={assets} onClose={close} onSaved={()=>{close();void client.invalidateQueries({queryKey:['assets',user,'bills']});}}/>}
  </>;
}

function BillTotals({totals}:{totals:Report['totals']}){
  return <div className="asset-totals" aria-label="按币种汇总">{totals.map(v=><section className="card stat" key={v.currency}>
    <h3 className="stat-label">{v.currency} 净支出<span>{v.count} 笔</span></h3><div className="stat-value">{v.net}</div>
    <p className="bill-breakdown"><span>应付 {v.due}</span> · <span>实付 {v.paid}</span> · <span>退款 {v.refund}</span></p>
  </section>)}</div>;
}

function focusPreview(summary:HTMLParagraphElement|null){
  summary?.focus({preventScroll:true});
  summary?.scrollIntoView?.({block:'start'});
}

function BillEditor({assets,input,onClose,onSaved}:{assets:AssetItem[];input:BillInput|'import';onClose:()=>void;onSaved:()=>void}){
  const [form,setForm]=useState<BillInput|undefined>(input==='import'?undefined:input);
  const [file,setFile]=useState<File>();
  const [review,setReview]=useState<{items:BillInput[];result:Preview}>();
  const editing=!!form?.version;
  const save=useMutation({mutationFn:async(commit:boolean)=>{
    const items=commit?review?.items:form?[form]:file?await readBillFile(file):undefined;
    if(!items)throw new Error('请选择文件并预览账单');
    const result=await apiOperation('post_api_v1_assets_bills',{params:{},json:{commit,items}});
    return {items,result};
  },onSuccess:(data,commit)=>{
    if(!commit){setReview(data);return;}
    const {created,updated,skipped}=data.result;
    toast.success('已新增 '+created+' 笔，更新 '+updated+' 笔，跳过 '+skipped+' 笔');onSaved();
  }});
  function submit(e:FormEvent){e.preventDefault();if(!save.isPending)save.mutate(!!review);}
  return <Drawer open onClose={onClose} title={review?'确认账单预览':editing?'更新账单':form?'登记账单':'批量导入账单'} description="按注册域、账期和币种识别重复账单。请填写累计金额，净支出为实付减退款。">
    <form className="bill-editor" onSubmit={submit}>
      {review?<>
        <p ref={focusPreview} className="asset-summary" role="status" tabIndex={-1}>新增 {review.result.created} 笔 · 更新 {review.result.updated} 笔 · 跳过 {review.result.skipped} 笔</p>
        {review.result.skipped>0&&<p className="asset-summary">以下按本批次的唯一账单汇总，已登记且金额一致的账单只列一次。</p>}
        <BillTotals totals={review.result.totals}/>
        {review.result.items.map(v=><div className="card bill-preview" key={billKey(v)}>
          <strong>{v.name} · {v.registrar}</strong>
          <p><span>{v.period_start}</span> 至 <span>{v.period_end}</span></p>
          <p>{v.currency} · <span>应付 {v.due}</span> · <span>实付 {v.paid}</span> · <span>退款 {v.refund}</span> · <span>净支出 {v.net}</span></p>
          <p><span>应付日 {v.due_date}</span> · <span>提醒 {reminderStatus(v)}</span></p>
        </div>)}
      </>:form?<fieldset className="field-set" disabled={save.isPending}>
        <Field label="登记域名" showSelection help={'注册商为 '+form.registrar}><select disabled={editing} value={form.name} onChange={e=>{
          const selected=assets.find(v=>v.name===e.target.value);if(selected)setForm(newBill(selected));
        }}>{editing?<option value={form.name}>{form.name}</option>:assets.map(v=><option value={v.name} key={v.name}>{v.name}</option>)}</select></Field>
        <div className="field-row">
          <Field label="账期开始"><input type="date" required readOnly={editing} value={form.period_start} onChange={e=>setForm({...form,period_start:e.target.value})}/></Field>
          <Field label="账期结束"><input type="date" required readOnly={editing} min={form.period_start} value={form.period_end} onChange={e=>setForm({...form,period_end:e.target.value})}/></Field>
          <Field label="应付日"><input type="date" required value={form.due_date} onChange={e=>setForm({...form,due_date:e.target.value})}/></Field>
          <Field label="提醒日" help="留空不提醒。付清或已提醒的账单不会重复提醒。"><input type="date" max={form.due_date} value={form.remind_on} onChange={e=>setForm({...form,remind_on:e.target.value})}/></Field>
          <Field label="币种"><input required readOnly={editing} maxLength={3} value={form.currency} onChange={e=>setForm({...form,currency:e.target.value.toUpperCase()})}/></Field>
          <Field label="应付"><input required inputMode="decimal" value={form.due} onChange={e=>setForm({...form,due:e.target.value})}/></Field>
          <Field label="实付"><input required inputMode="decimal" value={form.paid} onChange={e=>setForm({...form,paid:e.target.value})}/></Field>
          <Field label="退款"><input required inputMode="decimal" value={form.refund} onChange={e=>setForm({...form,refund:e.target.value})}/></Field>
        </div>
      </fieldset>:<>
        <Field label="选择账单文件" help="XLSX 首张工作表或 UTF-8 CSV。日期使用 YYYY-MM-DD，金额按文本填写。最多 500 条、2 MB。"><input required disabled={save.isPending} type="file" accept=".xlsx,.csv" onChange={e=>setFile(e.target.files?.[0])}/></Field>
        <div className="card"><h3>表头示例</h3><p className="asset-example">{billHeaders}</p><p>可用本页导出的账单作为模板。新账单版本填 0，更新时保留原版本。</p></div>
      </>}
      {save.error&&<ErrorState inline error={save.error}/>}
      <div className="form-actions">
        {review?<Button disabled={save.isPending} onClick={()=>{setReview(undefined);save.reset();setFile(undefined);}}>返回修改</Button>:<Button onClick={onClose}>取消</Button>}
        <Button type="submit" variant="primary" pending={save.isPending}>{review?'确认入账':'预览账单'}</Button>
      </div>
    </form>
  </Drawer>;
}

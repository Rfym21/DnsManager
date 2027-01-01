import {useListFilters} from '../lib/list-filters';
import {ListToolbar} from '../components/list-toolbar';
import {SnapshotLinks} from '../components/snapshot-links';
import {usePageSelection} from '../lib/page-selection';
import {BulkActions} from '../components/management';
import {ImportZones} from '../components/import-zones';
import {DomainDate} from '../components/domain-dates';
import {SelectAll} from '../components/bulk-bar';
import {useRef,useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import {Folder,Globe,Pencil,Plus,Trash2} from 'lucide-react';
import {toast} from 'sonner';
import {api,errorMessage,queryString} from '../lib/api';
import {useAuth} from '../lib/context';
import {accountLabels} from '../lib/domain-labels';
import type {Account,Domain,List,Provider,ResourceObject} from '../lib/types';
import {Button,Confirm,Drawer,EmptyState,ErrorState,Field,IconButton,LoadingBoundary,PageHeader,Pagination} from '../components/ui';
import './domains.css';

export function DomainsPage(){
  const client=useQueryClient();
  const startRef=useRef<HTMLDivElement>(null);
  const{session}=useAuth();
  const admin=session?.user.role==='admin'&&!session.domain_id;
  const {params,page,filter,setPage,clearFilters}=useListFilters(clearSelection);
  const search=params.get('search')??'';
  const[importing,setImporting]=useState(false);
  const providers=useQuery({queryKey:['providers'],queryFn:()=>api<List<Provider>>('/providers'),enabled:admin});
  const categories=useQuery({queryKey:['objects','categories'],queryFn:()=>api<List<ResourceObject>>('/objects/categories'),enabled:admin});
  const query=useQuery({queryKey:['domains',params.toString()],queryFn:({signal})=>api<List<Domain>>('/domains'+queryString({...Object.fromEntries(params),page,page_size:50}),{signal})});
  const[selected,setSelected]=usePageSelection(query.data?.items);
  function clearSelection(){setSelected([]);}
  const accounts=useQuery({queryKey:['accounts'],queryFn:({signal})=>api<List<Account>>('/accounts',{signal}),enabled:admin});
  const[open,setOpen]=useState(false);
  const[editing,setEditing]=useState<Domain|null>(null);
  const[deleting,setDeleting]=useState<Domain|null>(null);
  const[form,setForm]=useState({account_id:'',provider_domain_id:'',name:'',category:'',remark:'',hidden:false,quicklogin_enabled:false,create:false});
  const[error,setError]=useState<unknown>();
  const zones=useQuery({queryKey:['account-domains',form.account_id],queryFn:({signal})=>api<List<{id:string;name:string}>>(`/accounts/${form.account_id}/domains`,{signal}),enabled:open&&!editing&&!!form.account_id,retry:1});
  const save=useMutation({mutationFn:()=>api(editing?`/domains/${editing.id}`:'/domains',{method:editing?'PATCH':'POST',json:editing?{category:form.category,remark:form.remark,hidden:form.hidden,quicklogin_enabled:form.quicklogin_enabled}:{account_id:form.account_id,provider_domain_id:form.provider_domain_id,name:form.name,category:form.category,remark:form.remark,create:form.create}}),onSuccess:()=>{client.invalidateQueries({queryKey:['domains']});setOpen(false);toast.success('域名已保存');},onError:setError});
  const remove=useMutation({mutationFn:(id:string)=>api(`/domains/${id}`,{method:'DELETE'}),onSuccess:()=>{setDeleting(null);client.invalidateQueries({queryKey:['domains']});toast.success('域名已从管理实例移除');},onError:e=>toast.error(errorMessage(e))});
  function edit(d:Domain|null){setEditing(d);setForm({account_id:d?.account_id??'',provider_domain_id:d?.provider_domain_id??'',name:d?.name??'',category:d?.category??'',remark:d?.remark??'',hidden:d?.hidden??false,quicklogin_enabled:d?.quicklogin_enabled??false,create:false});setError(undefined);setOpen(true);}

  const account=params.get('account_id')??'';
  const category=params.get('category')??'';
  const expiry=params.get('expiry_status')??'';
  const sort=params.get('sort')??'name';
  const filtered=!!(search||account||category||expiry);
  const domains=query.data?.items??[];
  const allSelected=domains.length>0&&domains.every(d=>selected.includes(d.id));
  const labels=accountLabels(accounts.data?.items??[],true);
  const filterAccount=admin&&labels.get(account);
  const formAccount=accounts.data?.items.find(a=>a.id===form.account_id);
  const canCreate=providers.data?.items.find(p=>p.category==='dns'&&p.id===formAccount?.provider)?.capabilities?.create_domain;

  return <div className="domains-page">
    <PageHeader title="域名" description="快速搜索、分类并进入域名的解析记录。" action={admin&&<>
      <Button onClick={()=>setImporting(true)}>批量导入平台域名</Button>
      <Button variant="primary" onClick={()=>edit(null)}><Plus size={16}/>添加域名</Button>
    </>}/>
    <ListToolbar label="筛选与排序" refresh={()=>query.refetch()} pending={query.isFetching}
      active={[account,category,expiry,sort!=='name']}
      search={<input type="search" className="search" aria-label="搜索域名" placeholder="搜索域名或备注" value={search} onChange={e=>filter('search',e.target.value)}/>}>
      {admin&&<select aria-label="账户筛选" value={account} onChange={e=>filter('account_id',e.target.value)}>
        <option value="">全部账户</option>
        {accounts.data?.items.map(a=><option key={a.id} value={a.id}>{labels.get(a.id)}</option>)}
      </select>}
      <input aria-label="分类筛选" list="domain-categories" placeholder="分类" value={category} onChange={e=>filter('category',e.target.value)}/>
      <select aria-label="到期状态" value={expiry} onChange={e=>filter('expiry_status',e.target.value)}>
        <option value="">全部到期状态</option>
        <option value="expiring">30天内到期</option>
        <option value="expired">已到期</option>
        <option value="valid">超过30天</option>
        <option value="unknown">未查询</option>
      </select>
      <select aria-label="域名排序" value={sort} onChange={e=>filter('sort',e.target.value)}>
        <option value="name">按域名排序</option>
        <option value="expires_at">按到期时间</option>
        <option value="created_at">按添加时间</option>
      </select>
    </ListToolbar>
    {filterAccount&&<p className="field-selection">筛选账户 · {filterAccount}</p>}
    <datalist id="domain-categories">{admin&&categories.data?.items.map(c=><option key={c.id} value={typeof c.data.name==='string'&&c.data.name?c.data.name:c.name}/>)}</datalist>
    {admin&&<BulkActions kind="domains" ids={selected} onComplete={clearSelection}/>}
    <div ref={startRef} tabIndex={-1} role="region" aria-label="域名查询结果">
      <LoadingBoundary pending={query.isPending} error={query.error} hasData={!!query.data} retry={()=>query.refetch()}>
        <div className="table-card">
          {domains.length>0&&<div className="table-scroll">
            <table className="responsive-table domain-table" aria-label="域名列表">
              <thead><tr>
                {admin&&<th scope="col" className="row-select">
                  <label>
                    <SelectAll aria-label="选择当前页全部域名" checked={allSelected} partial={selected.length>0&&!allSelected}
                      onChange={e=>setSelected(e.target.checked?domains.map(d=>d.id):[])}/>
                    <span className="mobile-label">全选本页</span>
                  </label>
                </th>}
                <th scope="col">域名</th>
                <th scope="col">平台</th>
                <th scope="col">分类</th>
                <th scope="col">到期日期</th>
                <th scope="col">备注</th>
                <th scope="col">操作</th>
              </tr></thead>
              <tbody>{domains.map(d=><tr key={d.id}>
                {admin&&<td className="row-select">
                  <label>
                    <input type="checkbox" aria-label={'选择域名 '+d.name} checked={selected.includes(d.id)}
                      onChange={e=>setSelected(e.target.checked?[...selected,d.id]:selected.filter(id=>id!==d.id))}/>
                  </label>
                </td>}
                <td className="domain-name"><Link to={`/domains/${d.id}`} className="mono">{d.name}</Link></td>
                <td className="domain-provider"><span>{d.provider}</span></td>
                <td className="domain-category"><Folder className="mobile-label" size={14}/>{d.category||'未分类'}</td>
                <td className="domain-expiry">
                  <span><span className="mobile-label" aria-hidden="true">到期</span><DomainDate value={d.expires_at}/></span>
                  <small className="cell-secondary">{d.expiry_notice_enabled?'提醒已开启':'提醒已关闭'}</small>
                </td>
                <td className={d.remark?'domain-remark':'domain-no-remark'}>
                  <span className="mobile-label" aria-hidden="true">备注</span>{d.remark||'—'}
                </td>
                <td className="domain-actions">
                  <div className="actions">
                    <Link className="btn ghost" to={`/domains/${d.id}`}><Globe size={15}/>记录</Link>
                    <SnapshotLinks domain={d}/>
                    {admin&&<>
                      <IconButton label={`编辑 ${d.name}`} onClick={()=>edit(d)}><Pencil size={16}/></IconButton>
                      <IconButton label={`移除 ${d.name}`} onClick={()=>setDeleting(d)}><Trash2 size={16}/></IconButton>
                    </>}
                  </div>
                </td>
              </tr>)}</tbody>
            </table>
          </div>}
          {query.data&&!domains.length&&<EmptyState title={filtered?'没有匹配域名':'还没有管理域名'}
            description={filtered?'调整搜索词或清除筛选。':admin?'连接 DNS 平台后，将平台中的域名添加到实例。':'目前没有可查看的域名，请联系管理员确认授权范围。'}
            action={filtered?<Button onClick={clearFilters}>清除筛选</Button>:admin?<Button variant="primary" onClick={()=>edit(null)}>添加域名</Button>:undefined}/>}
          <Pagination startRef={startRef} page={page} total={query.data?.pagination?.total} onPage={setPage}/>
        </div>
      </LoadingBoundary>
    </div>
    <Drawer open={open} onClose={()=>!save.isPending&&setOpen(false)} title={editing?'编辑域名':'添加管理域名'} footer={<>
      <Button onClick={()=>setOpen(false)} disabled={save.isPending}>取消</Button>
      <Button variant="primary" pending={save.isPending} form="domain-form" type="submit">保存域名</Button>
    </>}>
      <form id="domain-form" onSubmit={e=>{e.preventDefault();save.mutate();}}>
        {!!error&&<ErrorState inline error={error}/>}
        {editing?<dl>
          <div className="field"><dt className="field-label">DNS 平台账户</dt>
            <dd className="field-selection">{labels.get(editing.account_id)??[editing.account_id,editing.provider].filter(Boolean).join(' · ')}</dd>
          </div>
          <div className="field"><dt className="field-label">域名</dt><dd className="mono field-selection">{editing.name}</dd></div>
        </dl>:<>
          <Field label="DNS 平台账户" showSelection>
            <select required value={form.account_id}
              onChange={e=>setForm({...form,account_id:e.target.value,name:'',provider_domain_id:'',create:false})}>
              <option value="">选择账户</option>
              {accounts.data?.items.map(a=><option key={a.id} value={a.id}>{labels.get(a.id)}</option>)}
            </select>
          </Field>
          {!!canCreate&&<label className="check-field">
            <input type="checkbox" checked={form.create} onChange={e=>setForm({...form,create:e.target.checked})}/>在平台创建新域名或 Zone
          </label>}
          {!form.create&&zones.data&&<Field label="从平台域名列表选择" showSelection>
            <select value={form.provider_domain_id} onChange={e=>{
              const zone=zones.data.items.find(z=>z.id===e.target.value);
              setForm({...form,provider_domain_id:e.target.value,name:zone?.name??''});
            }}>
              <option value="">选择域名，或下方手动输入</option>
              {zones.data.items.map(z=><option key={z.id} value={z.id}>{z.name}</option>)}
            </select>
          </Field>}
          {!form.create&&zones.isError&&<ErrorState inline error={zones.error} retry={()=>zones.refetch()}/>}
          <Field label="域名">
            <input required className="mono" value={form.name} onChange={e=>setForm({...form,name:e.target.value})}/>
          </Field>
          {!form.create&&<Field label="平台域名 ID">
            <input required value={form.provider_domain_id} onChange={e=>setForm({...form,provider_domain_id:e.target.value})}/>
          </Field>}
        </>}
        <Field label="分类"><input list="domain-categories" value={form.category} onChange={e=>setForm({...form,category:e.target.value})}/></Field>
        <Field label="备注"><textarea value={form.remark} onChange={e=>setForm({...form,remark:e.target.value})}/></Field>
        {editing&&<>
          <label className="check-field"><input type="checkbox" checked={form.hidden} onChange={e=>setForm({...form,hidden:e.target.checked})}/>隐藏域名</label>
          <label className="check-field"><input type="checkbox" checked={form.quicklogin_enabled} onChange={e=>setForm({...form,quicklogin_enabled:e.target.checked})}/>允许域名单独登录</label>
        </>}
      </form>
    </Drawer>
    <ImportZones open={importing} accounts={accounts.data?.items??[]} onClose={()=>setImporting(false)}/>
    <Confirm open={!!deleting} onClose={()=>setDeleting(null)} danger pending={remove.isPending} title="移除管理域名" confirmLabel="确认移除" description={`从本实例移除 ${deleting?.name}，不会删除平台中的 DNS 解析。关联任务和证书需先处理。`} onConfirm={()=>deleting&&remove.mutate(deleting.id)}/>
  </div>;
}

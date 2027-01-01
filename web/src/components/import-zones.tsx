import {useEffect,useRef,useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {api,queryString} from '../lib/api';
import type {Account,List} from '../lib/types';
import {accountLabels} from '../lib/domain-labels';
import {SelectAll} from './bulk-bar';
import {Button,Drawer,ErrorState,Field,LoadingBoundary,Pagination} from './ui';

type Zone={id:string;name:string};
type ImportResult={failed:number;succeeded:number;items:{id:string;status:number;result:{message?:string}}[]};

export function ImportZones({open,onClose,accounts}:{open:boolean;onClose:()=>void;accounts:Account[]}){
  const client=useQueryClient();
  const [account,setAccount]=useState('');
  const [selected,setSelected]=useState<string[]>([]);
  const [page,setPage]=useState(1);
  const [search,setSearch]=useState('');
  const summary=useRef<HTMLSpanElement>(null);
  const detail=useRef<HTMLParagraphElement>(null);
  const query=useQuery({
    queryKey:['import-zones',account,page,search],
    queryFn:({signal})=>api<List<Zone>>('/accounts/'+account+'/domains'+queryString({page,page_size:50,search}),{signal}),
    enabled:open&&!!account,
  });
  const items=query.data?.items??[];
  const chosen=items.filter(zone=>selected.includes(zone.id));
  const mutation=useMutation({
    mutationFn:(domains:{account_id:string;provider_domain_id:string;name:string}[])=>api<ImportResult>('/domain-batches',{method:'POST',json:{operation:'import',domains}}),
    onSuccess:()=>{void client.invalidateQueries({queryKey:['domains']});},
  });
  const result=mutation.data;
  const firstFailure=result?.items.findIndex(item=>item.status>=400)??-1;
  useEffect(()=>{if(result)summary.current?.focus();},[result]);

  function changeSelection(ids:string[]){
    // Stop observing the old batch when its scope changes, even if it is still running.
    mutation.reset();
    setSelected(ids);
  }
  function changePage(next:number){
    setPage(next);
    changeSelection([]);
  }
  function submit(){
    const domains=chosen.map(zone=>({account_id:account,provider_domain_id:zone.id,name:zone.name}));
    mutation.mutate(domains,{onSuccess:()=>setSelected([])});
  }
  function showDetail(){
    detail.current?.focus({preventScroll:true});
    detail.current?.scrollIntoView?.({block:'center'});
  }
  function close(){
    changePage(1);
    setAccount('');
    setSearch('');
    onClose();
  }
  const labels=accountLabels(accounts,true);
  const footer=result?<>
    <span ref={summary} role="status" tabIndex={-1}>成功 {result.succeeded} · 失败 {result.failed}</span>
    {!!result.items.length&&<Button onClick={showDetail}>{firstFailure>=0?'查看失败项':'查看导入明细'}</Button>}
  </>:<Button variant="primary" disabled={!chosen.length} pending={mutation.isPending} onClick={submit}>导入已选 {chosen.length} 项</Button>;

  return <Drawer open={open} onClose={close} title="批量导入平台域名" description="选择平台账户，勾选要导入的域名。" footer={footer}>
    <Field label="平台账户" showSelection>
      <select value={account} onChange={e=>{setAccount(e.target.value);changePage(1);}}>
        <option value="">选择账户</option>
        {accounts.map(a=><option key={a.id} value={a.id}>{labels.get(a.id)}</option>)}
      </select>
    </Field>
    <Field label="搜索平台域名"><input value={search} onChange={e=>{setSearch(e.target.value);changePage(1);}}/></Field>
    {mutation.error&&<ErrorState inline error={mutation.error}/>}
    <LoadingBoundary pending={query.isFetching&&!query.data} error={query.error} hasData={!!query.data}>
      {query.data&&!items.length&&<p role="status">{search?'没有匹配的域名，请更换搜索词。':'此账户暂无可导入的域名。'}</p>}
      {query.data&&<>
        <label className="check-field"><SelectAll checked={!!items.length&&chosen.length===items.length}
          partial={chosen.length>0&&chosen.length<items.length} disabled={!items.length||mutation.isPending}
          onChange={e=>changeSelection(e.target.checked?items.map(zone=>zone.id):[])}/>选择本页全部域名</label>
        {items.map(zone=><label className="check-field" key={zone.id}>
          <input type="checkbox" checked={selected.includes(zone.id)} disabled={mutation.isPending}
            onChange={e=>changeSelection(e.target.checked?[...selected,zone.id]:selected.filter(id=>id!==zone.id))}/>
          {zone.name}
        </label>)}
        <Pagination resetDrawer page={page} total={query.data.pagination?.total} onPage={changePage}/>
      </>}
    </LoadingBoundary>
    {result&&<section>
      <h3>导入明细</h3>
      {result.items.map((item,i)=><p key={i} className="record-value" tabIndex={-1} ref={i===Math.max(0,firstFailure)?detail:undefined}>
        {item.id} · {item.status<400?'已添加':item.result.message??'添加失败'}
      </p>)}
    </section>}
  </Drawer>;
}

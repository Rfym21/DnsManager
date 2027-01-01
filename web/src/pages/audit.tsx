import {useRef} from 'react';
import {useListFilters} from '../lib/list-filters';
import {ListToolbar} from '../components/list-toolbar';
import {useQuery} from '@tanstack/react-query';
import {api,formatTime,queryString} from '../lib/api';
import {useAuth} from '../lib/context';
import {domainLabels} from '../lib/domain-labels';
import type {Domain,List,User} from '../lib/types';
import {EmptyState,Field,LoadingBoundary,PageHeader,Pagination} from '../components/ui';
import './audit.css';

type Audit={id:string;action:string;resource_type:string;resource_id:string;domain_id?:string;request_id:string;actor_id:string;detail:unknown;created_at:string};
export function AuditLogPage(){
 const startRef=useRef<HTMLElement>(null);
 const {params,page,filter,setPage,clearFilters}=useListFilters();const{session}=useAuth();
 const query=useQuery({queryKey:['audit',params.toString()],queryFn:({signal})=>api<List<Audit>>('/audit'+queryString({...Object.fromEntries(params),page,page_size:50}),{signal})});
 const users=useQuery({queryKey:['users'],queryFn:({signal})=>api<List<User>>('/users',{signal}),enabled:session?.user.role==='admin'});
 const domains=useQuery({queryKey:['domains','audit'],queryFn:({signal})=>api<List<Domain>>('/domains',{signal})});
 const labels=domainLabels(domains.data?.items??[]);
 return <><PageHeader title="审计日志" description="按操作人、域名、关键词和日期查询。日期按 UTC 筛选，事件时间按本地时区显示。"/>
    <ListToolbar clear={clearFilters}
      active={['actor_id','domain_id','from','to'].map(key=>params.get(key))}
      search={<input type="search" className="search" aria-label="搜索审计日志" placeholder="搜索审计日志" title="操作、资源、用户名或详情" value={params.get('search')??''} onChange={e=>filter('search',e.target.value)}/>}>
      {users.data&&<select aria-label="操作人筛选" value={params.get('actor_id')??''} onChange={e=>filter('actor_id',e.target.value)}><option value="">全部操作人</option>{users.data.items.map(u=><option key={u.id} value={u.id}>{u.username}</option>)}</select>}
      <select aria-label="审计域名筛选" value={params.get('domain_id')??''} onChange={e=>filter('domain_id',e.target.value)}><option value="">全部授权域名</option>{domains.data?.items.map(d=><option key={d.id} value={d.id}>{labels.get(d.id)}</option>)}</select>
      <Field label="开始日期"><input type="date" value={params.get('from')?.slice(0,10)??''} onChange={e=>filter('from',e.target.value?e.target.value+'T00:00:00Z':'')}/></Field>
      <Field label="结束日期"><input type="date" value={params.get('to')?.slice(0,10)??''} onChange={e=>filter('to',e.target.value?e.target.value+'T23:59:59Z':'')}/></Field>
    </ListToolbar>
    <section className="audit-results" ref={startRef} tabIndex={-1} aria-label="审计事件列表">
      <LoadingBoundary pending={query.isPending} error={query.error} hasData={!!query.data} retry={()=>query.refetch()}>
        <div className="table-card">
          <div className="table-scroll"><table className="responsive-table">
            <thead><tr><th>时间</th><th>操作人</th><th>操作</th><th>资源</th><th>请求编号</th><th>详情</th></tr></thead>
            <tbody>{query.data?.items.map(event=><tr key={event.id}>
              <td className="row-title">{formatTime(event.created_at)}</td>
              <td className="mono" data-label="操作人">{users.data?.items.find(u=>u.id===event.actor_id)?.username??event.actor_id??'系统'}</td>
              <td data-label="操作">{event.action}</td>
              <td className="mono" data-label="资源">{event.resource_type} · {event.resource_id}</td>
              <td className="mono" data-label="请求编号">{event.request_id}</td>
              <td data-label="详情">
                <details>
                  <summary aria-label={`查看 ${event.action} 详情，编号 ${event.request_id||event.id}`}>查看</summary>
                  <pre className="log-view" dir="ltr" tabIndex={0} role="region" aria-label={`审计详情 ${event.request_id||event.id}`}>{JSON.stringify(event.detail,null,2)}</pre>
                </details>
              </td>
            </tr>)}</tbody>
          </table></div>
          {query.data&&!query.data.items.length&&<EmptyState title="暂无匹配事件"/>}
          <Pagination page={page} total={query.data?.pagination?.total} onPage={setPage} startRef={startRef}/>
        </div>
      </LoadingBoundary>
    </section>
  </>;
}

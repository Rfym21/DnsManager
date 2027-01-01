import {useQuery} from '@tanstack/react-query';
import {absoluteName} from '../lib/records';
import {apiOperation} from '../lib/api';
import type {DNSRecord} from '../lib/types';
import {Button,Drawer,LoadingBoundary} from './ui';

export function RecordDetail({domainID,domainName,record,onClose}:{domainID:string;domainName:string;record:DNSRecord;onClose:()=>void}){
  const query=useQuery({queryKey:['record-detail',domainID,record.id],queryFn:({signal})=>apiOperation('get_api_v1_domains_id_records_record',{params:{id:domainID,record:record.id!},signal}),retry:false,staleTime:0});
  const detail=query.data?.record;
  return <Drawer open onClose={onClose} title="解析记录详情" description={absoluteName(record.name,domainName)} footer={<Button pending={query.isFetching} onClick={()=>query.refetch()}>读取最新配置</Button>}>
    <LoadingBoundary pending={query.isPending} error={query.error} hasData={!!query.data} retry={()=>query.refetch()}>
      {detail&&<dl className="definition">
        <dt>平台记录 ID</dt><dd className="mono">{detail.id}</dd>
        <dt>类型</dt><dd>{detail.type}</dd>
        <dt>主机记录</dt><dd className="mono">{detail.name}</dd>
        <dt>记录值</dt>
        <dd className="mono record-value">
          {detail.values&&detail.values.length>1
            ? <ol className="list-decimal pl-7" aria-label="记录值">{detail.values.map((value,index)=><li key={index}>{value}</li>)}</ol>
            : detail.values?.[0]??detail.value}
        </dd>
        <dt>线路</dt><dd>{detail.line??'默认'}</dd>
        <dt>TTL</dt><dd>{detail.ttl===1?'自动':detail.ttl+' 秒'}</dd>
        <dt>状态</dt><dd>{detail.enabled?'启用':'暂停'}</dd>
        <dt>代理</dt><dd>{detail.proxied?'已开启':'关闭'}</dd>
        <dt>优先级 / 权重</dt><dd>{detail.priority??'—'} / {detail.weight??'—'}</dd>
        <dt>备注</dt><dd>{detail.remark||'—'}</dd>
      </dl>}
    </LoadingBoundary>
  </Drawer>;
}

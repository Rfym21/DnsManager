import {useMutation} from '@tanstack/react-query';
import {api} from '../lib/api';
import type {Schemas} from '../generated/contracts';
import {Button,ErrorState,Field} from './ui';

type Config=Schemas['OptimizationSettings'];
export function OptimizationSettings({value,onChange}:{value:Config;onChange:(value:Config)=>void}){
 const quota=useMutation({mutationFn:()=>api<{items:{source_provider:string;result?:{remaining?:number;unlimited?:boolean};error?:string}[];failed:number}>('/optimizations/quotas')});
 const config=(key:string,next:string)=>onChange({...value,source_config:{...value.source_config,[key]:next}});
 return <section className="card"><h2>默认优选 IP 来源</h2><p className="sub">用于 MCP 旧格式新建优选任务。已有任务保留各自配置。</p><Field label="默认优选来源"><select value={value.source_provider??''} onChange={e=>onChange({...value,source_provider:e.target.value as Config['source_provider']})}><option value="">由任务配置</option><option value="wetest">Wetest</option><option value="hostmonit">Hostmonit</option><option value="xingpingcn">xingpingcn</option></select></Field><Field label="默认来源密钥" help="留空保留已保存的密钥。"><input type="password" autoComplete="new-password" value={value.source_config?.key??''} onChange={e=>config('key',e.target.value)}/></Field><Field label="默认 CDN"><select value={value.source_config?.cdn_type??'1'} onChange={e=>config('cdn_type',e.target.value)}><option value="1">Cloudflare</option><option value="2">CloudFront</option><option value="3">Gcore</option><option value="4">EdgeOne</option></select></Field><Button pending={quota.isPending} onClick={()=>quota.mutate()}>查询已保存来源余额</Button>{quota.error&&<ErrorState inline error={quota.error}/>} {quota.data?.items.map((item,index)=><p key={index}>{item.source_provider}：{item.error??(item.result?.unlimited?'不限次数':'剩余 '+item.result?.remaining+' 次')}</p>)}</section>;
}

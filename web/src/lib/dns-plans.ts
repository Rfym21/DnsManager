import {api,queryString} from './api';
import type {DNSRecord,List} from './types';

export const groupKinds={add:'新增',conflict:'冲突',same:'相同',target_only:'目标独有',unsupported:'不支持'};
export type GroupKind=keyof typeof groupKinds;
export const kinds=Object.keys(groupKinds) as GroupKind[];
export const planModes={compare:'跨云对照',restore:'快照恢复',reverse:'反向恢复',cluster:'集群同步'};
export const planStates={collecting:'采集中',ready:'预览就绪',claimed:'已提交',expired:'已过期',failed:'采集失败'};
export const groupActions={skip:'跳过',create:'新增',update:'更新',delete:'删除'};
export const groupResults={pending:'待处理',unknown:'结果未知',success:'已成功',failed:'未写入',partial:'部分成功'};
export interface Plan {
 id:string;mode:keyof typeof planModes;status:keyof typeof planStates;zone:string;
 source_domain_id:string;target_domain_id:string;source_provider:string;target_provider:string;
 source_snapshot_id?:string;target_snapshot_id?:string;source_time?:string;target_time?:string;
 job_id?:string;apply_job_id?:string;job_state?:string;created_at:string;expires_at?:string;
 version:string;parent_id?:string;policy_version:string;blocked_reason?:string;error_message?:string;
 can_apply:boolean;can_reverse:boolean;can_update:boolean;can_retry:boolean;can_reconcile:boolean;
 summary?:Partial<Record<GroupKind,number>>;target_groups:number;
}
export interface PlanGroup {
 key:string;name:string;type:string;line:string;route?:string;kind:GroupKind;reasons?:string[];
 source?:DNSRecord[];target?:DNSRecord[];action:keyof typeof groupActions;result?:keyof typeof groupResults;
}
export interface QueuedPlan {plan_id:string;job_id:string;}
export interface PlanPage extends List<PlanGroup> {plan:Plan;}
export const planPath=(id:string)=>'/dns-plans/'+encodeURIComponent(id);
export const planLink=(id:string)=>'/dns-plans'+queryString({id});
export function loadPlan(id:string,signal:AbortSignal,page:number,pageSize:number,kind?:GroupKind){
 return api<PlanPage>(planPath(id)+queryString({page,page_size:pageSize,kind}),{signal});
}
export function previewReverse(id:string){
 return api<QueuedPlan>(planPath(id)+'/reverse',{method:'POST',json:{}});
}

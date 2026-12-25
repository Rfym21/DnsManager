import {describe,expect,it} from 'vitest';
import type {Session,User} from './types';
import {allPages,canVisit} from './navigation';

function session(role:User['role'],domain_id?:string):Session {
  return {user:{role,id:'fixture',username:'fixture',enabled:true,totp_enabled:false},csrf_token:'',domain_id};
}
const pages=allPages.filter(page=>page.page);
const routes=(user:Session|null)=>pages.filter(page=>canVisit(user,page)).map(page=>page.to).sort();

describe('新增页面统一访问范围',()=>{
  it('所有路由保持唯一且避开静态资源目录',()=>{
    expect(new Set(allPages.map(page=>page.to)).size).toBe(allPages.length);
    expect(allPages.some(page=>/^\/(api|assets|health)(\/|$)/.test(page.to))).toBe(false);
    expect(routes(session('admin'))).toHaveLength(12);
  });
  it('普通会话仅可访问非管理模块',()=>{
    expect(routes(session('restricted'))).toEqual(['/ddns','/dns-plans','/passkeys','/snapshots','/topology']);
  });
  it('未登录和单域会话不能通过页面链接或命令面板访问新模块',()=>{
    for(const user of [null,session('domain'),session('admin','domain'),session('restricted','domain')]){
      expect(routes(user)).toEqual([]);
    }
  });
});

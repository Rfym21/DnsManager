import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthProvider} from '../lib/context';
import CertificateChecks from './certificate-checks';

function openChecks(restricted=false){
 const requests:Array<{path:string;method:string;body:unknown}>=[];
 const view={deployment_id:'first',enabled:true,active:true,version:4,mode:'strict',host:'www.example.test',port:443,grace_minutes:15,
  receipt_id:'confirmed-first',receipt_status:'confirmed',expected_fingerprint:'leaf-one',status:'mismatch',checked_at:'2026-12-01T17:01:00Z',
  endpoints:[{address:'one:443',status:'passed',fingerprint:'leaf-one'},{address:'two:443',status:'passed',fingerprint:'leaf-one'},{address:'three:443',status:'mismatch',fingerprint:'old-one'}]};
 vi.stubGlobal('fetch',async(path:string,init:RequestInit)=>{
  if(path==='/api/v1/auth/me')return Response.json({user:{id:'me',role:'admin'},domain_id:restricted?'zone-test':'',csrf_token:'csrf-fixture'});
  const method=init.method??'GET';const body=typeof init.body==='string'?JSON.parse(init.body):undefined;
  requests.push({path,method,body});
  if(path.startsWith('/api/v1/objects/deployments?'))return Response.json({items:['first','second'].map(id=>({id,name:id,data:{}})),pagination:{total:2}});
  if(method==='POST')return Response.json({job_id:'check-job',check_id:'check'});
  if(method==='PUT')return Response.json({...view,...body,status:body.enabled?'waiting':'disabled'});
  if(path.includes('/second/'))return Response.json({...view,deployment_id:'second',receipt_id:'second-receipt',receipt_status:'pending',status:'waiting',mode:'cdn',endpoints:[]});
  return Response.json(view);
 });
 const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
 render(<QueryClientProvider client={client}><AuthProvider><MemoryRouter initialEntries={['/certificate-checks']}><CertificateChecks/></MemoryRouter></AuthProvider></QueryClientProvider>);
 return requests;
}
afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('逐端点显示线上结果，重查只传递已保存的策略版本和回执',async()=>{
 const requests=openChecks();
 expect(await screen.findByText('平台已确认')).toBeVisible();
 const old=screen.getByText('three:443').closest('tr')!;
 expect(within(old).getByText('叶证书不符')).toBeVisible();
 expect(within(old).getByText('old-one')).toBeVisible();
 expect(screen.getAllByText('核验通过')).toHaveLength(2);
 fireEvent.click(screen.getByRole('button',{name:'仅重查证书'}));
 await waitFor(()=>expect(requests.filter(r=>r.method!=='GET')).toEqual([{path:'/api/v1/deployments/first/checks',method:'POST',body:{receipt_id:'confirmed-first',version:4}}]));
 fireEvent.change(screen.getByLabelText('部署目标'),{target:{value:'second'}});
 expect(await screen.findByText('等待人工核对')).toBeVisible();
 expect(screen.getByText(/不比对指纹/)).toBeVisible();
 expect(screen.queryByText('three:443')).toBeNull();
 expect(screen.getByRole('button',{name:'仅重查证书'})).toBeDisabled();
});

it('取消启用仅更新目标的核验策略',async()=>{
 const requests=openChecks();
 fireEvent.click(await screen.findByRole('button',{name:'核验设置'}));
 const form=within(await screen.findByRole('dialog'));
 fireEvent.click(form.getByLabelText('启用上线核验'));
 expect(form.getByLabelText('核验域名')).toBeDisabled();
 fireEvent.click(form.getByRole('button',{name:'保存设置'}));
 expect(await screen.findByText('未启用')).toBeVisible();
 expect(requests.filter(r=>r.method!=='GET')).toEqual([{path:'/api/v1/deployments/first/checks',method:'PUT',body:expect.objectContaining({enabled:false,version:4})}]);
});

it('单域会话不能请求核验或部署数据',async()=>{
 const requests=openChecks(true);
 expect(await screen.findByText('需要完整的管理员权限')).toBeVisible();
 expect(requests).toHaveLength(0);
});

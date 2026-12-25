import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {afterEach,expect,it,vi} from 'vitest';
import {AuthProvider} from '../lib/context';
import DDNSPage from './ddns';

const device={label:'Router',id:'dev',user_id:'me',domain_id:'site',account_id:'A1',hostname:'home.example.test',record_id:'rec',type:'A',provider:'cloudflare',created_at:'2023-01-01',expires_at:'2099-01-01'};
const issued='ddns_'+'a'.repeat(64);
const zone={name:'example.test',ascii_name:'example.test',id:'site',provider:'cloudflare',account_id:'A1'};
function mount({role='restricted',quick=false,write=true,enabled=true,supported=true,other=false,multiple=false,denied=false,expired=false}={}){
  const calls:{path:string;method:string;body?:unknown}[]=[];
  const copy=vi.fn().mockResolvedValue(undefined);
  vi.stubGlobal('navigator',Object.assign(Object.create(navigator),{clipboard:{writeText:copy}}));
  const permissions=write?['dns:read','dns:write','dns:restricted']:['dns:read'];
  const domains=[{...zone,permissions},...(multiple?[{...zone,id:'second',account_id:'A2',permissions}]:[])];
  let revoked=false;
  vi.stubGlobal('fetch',vi.fn(async(path:string,init:RequestInit)=>{
    const url=new URL(path,'https://local.test');
    const method=init.method??'GET';
    const body=init.body?JSON.parse(String(init.body)):undefined;
    calls.push({path,method,body});
    if(url.pathname==='/api/v1/auth/me')return Response.json({user:{id:'me',role},csrf_token:'csrf',domain_id:quick?'site':''});
    if(url.pathname==='/api/v1/domains')return Response.json({items:domains,pagination:{total:domains.length}});
    if(method!=='GET'){
      expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('csrf');
      if(denied)return Response.json({message:'private '+issued},{status:403});
      if(method==='DELETE'){revoked=true;return Response.json({ok:true});}
      return Response.json({item:{...device,...body},token:issued},{status:path.endsWith('rotate')?200:201});
    }
    if(url.pathname.endsWith('/ddns-tokens'))return Response.json({enabled,supported,items:[{...device,user_id:other?'other':'me',revoked_at:revoked?'2023-02-01':undefined,expires_at:expired?'2023-02-01':device.expires_at}]});
    if(url.pathname.endsWith('/records')){
      const type=url.searchParams.get('type');
      const value=type==='A'?'192.0.2.9':'2001:db8::9';
      const row={type,id:'rec',name:type==='A'?'home':'@',value};
      return Response.json({items:[row,{...row,id:'multi',values:[value,value]},{...row,id:'wildcard',name:'*'},{...row,id:'bad',type:'CNAME'}],pagination:{total:4}});
    }
    throw new Error('unexpected request');
  }));
  const client=new QueryClient({defaultOptions:{queries:{retry:false}}});
  render(<QueryClientProvider client={client}><AuthProvider><DDNSPage/></AuthProvider></QueryClientProvider>);
  return {client,copy,calls,writes:()=>calls.filter(v=>v.method!=='GET')};
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('误粘贴到搜索框或设备名的凭据不会进入查询参数、缓存键或写入请求',async()=>{
  const {calls,client}=mount();
  await screen.findByText('添加设备');
  fireEvent.change(screen.getByLabelText('查找域名'),{target:{value:issued}});
  fireEvent.click(screen.getByText('查找'));
  expect(screen.getByLabelText('查找域名')).toHaveValue('');
  fireEvent.click(screen.getByText('添加设备'));
  const dialog=within(await screen.findByRole('dialog'));
  const single=await dialog.findByRole('option',{name:/home.example.test · 192.0.2.9/});
  fireEvent.change(dialog.getByLabelText('搜索记录'),{target:{value:issued}});
  fireEvent.click(dialog.getByText('查找'));
  expect(dialog.getByLabelText('搜索记录')).toHaveValue('');
  fireEvent.change(dialog.getByLabelText('绑定记录'),{target:{value:(single as HTMLOptionElement).value}});
  fireEvent.change(dialog.getByLabelText('设备名称'),{target:{value:issued}});
  expect(dialog.getByText('发放凭据')).toBeDisabled();
  expect(JSON.stringify([calls,client.getQueriesData({})])).not.toContain(issued);
});

it('单域登录无法管理设备，同名域没有自动选择',async()=>{
  const first=mount({role:'admin',quick:true});
  await screen.findByText('请使用本人账户登录');
  expect(first.calls).toHaveLength(1);
  cleanup();vi.unstubAllGlobals();
  const second=mount({multiple:true});
  await screen.findByText(/example.test · cloudflare · A2/);
  expect(second.calls.some(v=>v.path.includes('/ddns-tokens'))).toBe(false);
  fireEvent.change(screen.getByLabelText('域名和平台账户'),{target:{value:'second'}});
  expect(await screen.findByText('暂无设备')).toBeInTheDocument();
  expect(second.calls.at(-1)?.path).toBe('/api/v1/domains/second/ddns-tokens');
});

it('子域用户只能选择单值记录，切换类型后清除旧选择，明文不进入缓存或示例',async()=>{
  const {copy,calls,writes,client}=mount();
  fireEvent.click(await screen.findByText('添加设备'));
  const dialog=within(await screen.findByRole('dialog'));
  const single=await dialog.findByRole('option',{name:/home.example.test · 192.0.2.9/});
  expect(dialog.queryByText(/multi|wildcard/)).not.toBeInTheDocument();
  const input=dialog.getByLabelText('绑定记录');
  fireEvent.change(input,{target:{value:(single as HTMLOptionElement).value}});
  fireEvent.change(dialog.getByLabelText('设备名称'),{target:{value:'NAS'}});
  fireEvent.change(dialog.getByLabelText('记录类型'),{target:{value:'AAAA'}});
  expect(dialog.getByText('发放凭据')).toBeDisabled();
  const root=await dialog.findByRole('option',{name:/example.test · 2001:db8::9/});
  fireEvent.change(input,{target:{value:(root as HTMLOptionElement).value}});
  fireEvent.change(dialog.getByLabelText('有效天数'),{target:{value:'30'}});
  fireEvent.click(dialog.getByText('发放凭据'));
  expect(await screen.findByText(issued)).toBeInTheDocument();
  expect(writes()).toEqual([{method:'POST',path:'/api/v1/domains/site/ddns-tokens',body:{label:'NAS',record_id:'rec',hostname:'example.test',type:'AAAA',expires_in_days:30}}]);
  fireEvent.click(screen.getByLabelText('复制指定 IPv6 地址示例'));
  expect(copy).toHaveBeenCalledWith(expect.stringContaining('/ddns/update?domains=example.test&token=<设备凭据>&ipv6=2001:db8::1'));
  fireEvent.click(screen.getByLabelText('复制自动推断来源地址示例'));
  expect(copy.mock.calls.at(-1)?.[0]).toMatch(/token=<设备凭据>$/);
  expect(JSON.stringify(copy.mock.calls)).not.toContain(issued);
  fireEvent.click(screen.getByLabelText('复制设备凭据'));
  expect(copy).toHaveBeenCalledWith(issued);
  fireEvent.click(screen.getByText('已保存，关闭'));
  expect(screen.queryByText(issued)).toBeNull();
  fireEvent.click(screen.getByText('配置示例'));
  expect(screen.queryByText(issued)).toBeNull();
  expect(screen.getByText(/&ip=192.0.2.1/)).toBeInTheDocument();
  expect(JSON.stringify([calls,client.getQueriesData({})])).not.toContain(issued);
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  expect(calls.some(v=>v.path.includes('/ddns/update'))).toBe(false);
});

it('本人确认轮换后仅得到一次新凭据，过期及他人凭据无法轮换',async()=>{
  const {writes}=mount();
  fireEvent.click(await screen.findByText('轮换'));
  expect(writes()).toHaveLength(0);
  fireEvent.click(screen.getByText('确认操作'));
  expect(await screen.findByText(issued)).toBeInTheDocument();
  expect(writes()).toEqual([{method:'POST',path:'/api/v1/domains/site/ddns-tokens/dev/rotate',body:{}}]);
  fireEvent.click(screen.getByLabelText('关闭面板'));
  expect(screen.queryByText(issued)).toBeNull();
  cleanup();vi.unstubAllGlobals();mount({expired:true});
  expect(await screen.findByText('已过期')).toBeInTheDocument();
  expect(screen.queryByText('轮换')).toBeNull();
});

it.each([{enabled:false},{supported:false},{write:false}])('关闭写入仍可撤销本人的设备 %o',async options=>{
  const {writes}=mount(options);
  expect(await screen.findByText('添加设备')).toBeDisabled();
  expect(screen.queryByText('轮换')).toBeNull();
  fireEvent.click(screen.getByText('撤销'));
  expect(writes()).toHaveLength(0);
  fireEvent.click(screen.getByText('确认操作'));
  await waitFor(()=>expect(writes()).toEqual([{method:'DELETE',path:'/api/v1/domains/site/ddns-tokens/dev'}]));
  expect(await screen.findByText('已撤销')).toBeInTheDocument();
});

it('管理员可撤销其他人的设备，不可代为轮换，拒绝请求时不展示服务端原文',async()=>{
  mount({role:'admin',other:true,denied:true});
  fireEvent.click(await screen.findByText('撤销'));
  expect(screen.queryByText('轮换')).toBeNull();
  fireEvent.click(screen.getByText('确认操作'));
  expect(await screen.findByRole('alert')).toHaveTextContent('读取和更新权限');
  expect(document.body.textContent).not.toContain(issued);
});

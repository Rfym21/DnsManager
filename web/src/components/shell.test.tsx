import {act,cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {MemoryRouter,Route,Routes} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import * as context from '../lib/context';
import type {User} from '../lib/types';
import {AppShell} from './shell';

afterEach(()=>{
 cleanup();
 vi.unstubAllGlobals();
 vi.restoreAllMocks();
});

function mount(role:User['role'],domain_id?:string,path='/audit'){
 const user={id:'fixture',username:'member',enabled:true,totp_enabled:false,role};
 vi.spyOn(context,'useAuth').mockReturnValue({session:{user,domain_id,csrf_token:''},loading:false,setSession:vi.fn()});
 render(<MemoryRouter initialEntries={[path]}>
  <Routes>
   <Route element={<AppShell/>}>
    <Route path="/domains/zone" element={<h1>已授权域名</h1>}/>
    <Route path="*" element={<button>页面操作</button>}/>
   </Route>
  </Routes>
 </MemoryRouter>);
}

it.each([
 ['admin',undefined,'/'],
 ['restricted',undefined,'/'],
 ['domain',undefined,'/domains'],
 ['admin','zone','/domains/zone'],
] as const)('侧栏和手机顶部的标志指向当前会话的首页 (%s, %s)',(role,domain,home)=>{
 mount(role,domain);
 const links=screen.getAllByRole('link',{name:'DNS Manager'});
 expect(links).toHaveLength(2);
 for(const link of links){
  expect(link).toHaveAttribute('href',home);
  expect(within(link).getByAltText('')).toHaveAttribute('src','/logo.svg');
 }
});

it.each([
 ['admin','/','总览'],
 ['restricted','/settings','无权访问'],
 ['restricted','/not-found','页面不存在'],
 ['admin','/jobs/missing/extra','页面不存在'],
 ['admin','/jobs/123','任务中心'],
 ['domain','/domains/zone','域名'],
] as const)('当前位置区分有效、无权和未知路由 (%s, %s)',(role,path,label)=>{
 mount(role,undefined,path);
 expect(document.querySelector('.breadcrumb span:last-child')).toHaveTextContent(label);
 expect(screen.getByRole('link',{name:'跳到主要内容'})).toHaveAttribute('href','#main-content');
 expect(screen.getByRole('main')).toHaveAttribute('tabindex','-1');
});

it('窄侧栏为每个菜单项提供唯一的可见短名称',()=>{
 mount('admin');
 const links=within(screen.getByRole('navigation')).getAllByRole('link');
 const labels=links.map(link=>link.querySelector('.nav-short-label')?.textContent);
 expect(labels.every(Boolean)).toBe(true);
 expect(new Set(labels).size).toBe(links.length);
});

it('手机导航关闭后焦点回到菜单按钮',async()=>{
 mount('admin');
 const trigger=screen.getByRole('button',{name:'打开导航'});
 fireEvent.click(trigger);
 const menu=await screen.findByRole('dialog',{name:'主导航'});
 fireEvent.keyDown(menu,{key:'Escape'});
 await waitFor(()=>expect(trigger).toHaveFocus());
});

it('从手机展开至桌面时将菜单焦点移到同一导航链接',async()=>{
 const phone=Object.assign(new EventTarget(),{matches:true});
 vi.stubGlobal('matchMedia',()=>phone);
 mount('admin');
 const trigger=screen.getByRole('button',{name:'打开导航'});
 const desktopLink=screen.getByRole('link',{name:'在线更新'});
 fireEvent.click(trigger);
 const menu=await screen.findByRole('dialog',{name:'主导航'});
 within(menu).getByRole('link',{name:'在线更新'}).focus();
 // A hidden menu button cannot be focused after crossing the breakpoint.
 vi.spyOn(trigger,'focus').mockImplementation(()=>{});
 act(()=>{
  phone.matches=false;
  phone.dispatchEvent(new Event('change'));
 });
 await waitFor(()=>expect(desktopLink).toHaveFocus());
 expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
});

it('搜索面板按 Esc 后恢复快捷键前的焦点和点击入口',async()=>{
 vi.stubGlobal('ResizeObserver',class {observe(){} unobserve(){} disconnect(){}});
 const oldScroll=HTMLElement.prototype.scrollIntoView;
 HTMLElement.prototype.scrollIntoView=vi.fn();
 try{
  mount('restricted');
  const action=screen.getByRole('button',{name:'页面操作'});
  const open=screen.getByRole('button',{name:/搜索页面/});
  for(const trigger of [action,open]){
   trigger.focus();
   if(trigger===action)fireEvent.keyDown(trigger,{ctrlKey:true,key:'k'});
   else fireEvent.click(trigger);
   const dialog=await screen.findByRole('dialog',{name:'搜索页面'});
   expect(within(dialog).queryByText('系统设置')).not.toBeInTheDocument();
   fireEvent.keyDown(dialog,{key:'Escape'});
   await waitFor(()=>expect(trigger).toHaveFocus());
  }
 }finally{
  HTMLElement.prototype.scrollIntoView=oldScroll;
 }
});

it('从手机导航点击标志后关闭菜单并返回授权域名',async()=>{
 mount('domain','zone');
 const open=screen.getByRole('button',{name:'打开导航'});
 expect(open).toHaveClass('icon-button','menu-button');
 fireEvent.click(open);
 const menu=await screen.findByRole('dialog',{name:'主导航'});
 fireEvent.click(within(menu).getByRole('link',{name:'DNS Manager'}));
 expect(await screen.findByRole('heading',{name:'已授权域名'})).toBeVisible();
 expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
});

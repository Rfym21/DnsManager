import * as Dialog from '@radix-ui/react-dialog';
import {Command} from 'cmdk';
import {ChevronRight,LogOut,Menu,Search,X} from 'lucide-react';
import {useEffect,useLayoutEffect,useRef,useState} from 'react';
import {matchPath,NavLink,Outlet,useLocation,useNavigate} from 'react-router-dom';
import {toast} from 'sonner';
import {api,errorMessage} from '../lib/api';
import {useAuth} from '../lib/context';
import {allPages,canVisit,navigation} from '../lib/navigation';
import {Brand,BrandMark} from './brand';
import {ThemeToggle} from './theme-toggle';
import {IconButton} from './ui';
import './sidebar.css';
import './shell.css';

const shortLabels:Record<string,string>={
 '/cloudflare':'CF 增强','/domain-assets':'资产成本',
 '/ddns':'DDNS','/certificate-workflows':'工作流','/objects/delegations':'委托',
 '/users':'用户权限','/tokens':'API',
};

function currentPage(pathname:string){
 return allPages.find(item=>matchPath(item.to,pathname)||
  (item.to==='/domains'||item.to==='/jobs')&&matchPath(item.to+'/:id',pathname));
}

// Scroll only the navigation list so resizing the menu never moves the document.
function revealLink(list:HTMLElement,link:Element|null){
 if(!link||!list.clientHeight)return;
 const box=list.getBoundingClientRect();
 const item=link.getBoundingClientRect();
 if(item.top<box.top)list.scrollTop+=Math.floor(item.top-box.top);
 else if(item.bottom>box.bottom)list.scrollTop+=Math.ceil(item.bottom-box.bottom);
}

function Navigation({items,onNavigate}:{items:typeof allPages;onNavigate:()=>void}){
 const {pathname}=useLocation();
 const nav=useRef<HTMLElement>(null);
 useLayoutEffect(()=>{
  const list=nav.current;
  if(!list)return;
  const active=list.querySelector('[aria-current="page"]');
  revealLink(list,active);
  if(typeof ResizeObserver==='undefined')return;
  const observer=new ResizeObserver(()=>revealLink(list,list.querySelector('a:focus-visible')??active));
  observer.observe(list);
  return()=>observer.disconnect();
 },[pathname]);
 const current=currentPage(pathname);
 return <nav ref={nav} aria-label="主导航">
  {navigation.map(group=>{
   const visible=group.items.filter(item=>items.includes(item));
   return visible.length>0&&<div key={group.group}>
    <div className="nav-group">{group.group}</div>
    {visible.map(item=><NavLink key={item.to} to={item.to} end={item!==current||item.to==='/'}
     title={item.label} aria-label={item.label} onClick={onNavigate}
     className={({isActive})=>'nav-item'+(isActive?' active':'')}>
     <item.icon size={17}/>
     <span className="nav-label">{item.label}</span>
     <span className="nav-short-label" aria-hidden="true">{shortLabels[item.to]??item.label}</span>
    </NavLink>)}
   </div>;
  })}
 </nav>;
}

function SearchPanel({items,onSelect,restoreFocus}:{items:typeof allPages;onSelect:(path:string)=>void;restoreFocus:()=>void}){
 const panel=useRef<HTMLDivElement>(null);
 useLayoutEffect(()=>{
  // A phone keyboard may shrink only the visual viewport, leaving 100dvh unchanged.
  const viewport=window.visualViewport;
  if(!viewport)return;
  const update=()=>{
   panel.current?.style.setProperty('--search-height',viewport.height+'px');
   panel.current?.style.setProperty('--search-top',viewport.offsetTop+'px');
  };
  update();
  viewport.addEventListener('resize',update);
  viewport.addEventListener('scroll',update);
  return()=>{
   viewport.removeEventListener('resize',update);
   viewport.removeEventListener('scroll',update);
  };
 },[]);
 return <Dialog.Content className="command-dialog" ref={panel} onCloseAutoFocus={event=>{
  event.preventDefault();
  if(document.activeElement===document.body)restoreFocus();
 }}>
  <Dialog.Title className="sr-only">搜索页面</Dialog.Title>
  <Dialog.Description className="sr-only">搜索你有权访问的管理页面</Dialog.Description>
  <Command>
   <Command.Input placeholder="搜索页面或操作…" aria-label="搜索页面"/>
   <Command.List className="command-list">
    <Command.Empty className="command-empty">没有找到匹配页面</Command.Empty>
    {items.map(item=><Command.Item className="command-item" key={item.to} value={item.label} onSelect={()=>onSelect(item.to)}>
     <item.icon size={16}/>{item.label}
    </Command.Item>)}
   </Command.List>
  </Command>
 </Dialog.Content>;
}

function restore(element:HTMLElement|null){
 if(!element?.isConnected||element===document.body)return false;
 element.focus();
 return document.activeElement===element;
}

export function AppShell(){
 const {session,setSession}=useAuth();
 const [mobile,setMobile]=useState(false);
 const [command,setCommand]=useState(false);
 const {pathname}=useLocation();
 const navigate=useNavigate();
 const isAdmin=session?.user.role==='admin'&&!session.domain_id;
 const items=allPages.filter(item=>canVisit(session,item));
 const page=currentPage(pathname);
 const current=!page?'页面不存在':items.includes(page)||page.to==='/'?page.label:'无权访问';
 const shell=useRef<HTMLDivElement>(null);
 const lastMenuLink=useRef<string|null>(null);
 const commandOpener=useRef<HTMLElement|null>(null);
 useEffect(()=>{
  const key=(event:KeyboardEvent)=>{
   if(!(event.ctrlKey||event.metaKey)||event.key.toLowerCase()!=='k'||event.repeat)return;
   event.preventDefault();
   if(!command)commandOpener.current=document.activeElement instanceof HTMLElement?document.activeElement:null;
   setCommand(!command);
  };
  window.addEventListener('keydown',key);
  return()=>window.removeEventListener('keydown',key);
 },[command]);
 useEffect(()=>{
  if(!mobile)return;
  const phone=window.matchMedia('(max-width:767px)');
  const closeOnResize=()=>{if(!phone.matches)setMobile(false);};
  phone.addEventListener('change',closeOnResize);
  return()=>phone.removeEventListener('change',closeOnResize);
 },[mobile]);
 const home=session?.domain_id?'/domains/'+session.domain_id:session?.user.role==='domain'?'/domains':'/';
 const closeMenu=()=>setMobile(false);
 const sidebar=(cls:string)=><aside className={cls}>
  <NavLink className="brand" to={home} aria-label="DNS Manager" onClick={closeMenu}><Brand/></NavLink>
  <div className="instance">你的自部署管理实例</div>
  <Navigation items={items} onNavigate={closeMenu}/>
  <div className="sidebar-footer">
   <span className="avatar" aria-hidden="true">{session?.user.username.slice(0,1).toUpperCase()}</span>
   <div><span className="sidebar-username">{session?.user.username}</span>
    <small>{session?.domain_id?'域名授权会话':isAdmin?'管理员':'受限用户'}</small>
   </div>
  </div>
 </aside>;
 const restoreMenu=()=>{
  const root=shell.current;
  if(!root||restore(root.querySelector('.menu-button')))return;
  const nav=root.querySelector<HTMLElement>('.sidebar nav');
  if(!nav)return;
  const links=nav.querySelectorAll<HTMLAnchorElement>('a');
  const equivalent=Array.from(links).find(link=>link.getAttribute('href')===lastMenuLink.current);
  const target=equivalent??nav.querySelector<HTMLElement>('[aria-current="page"]')??links[0];
  target?.focus({preventScroll:true});
  revealLink(nav,target);
 };
 return <div className="app-shell" ref={shell}>
  <a className="skip-link" href="#main-content">跳到主要内容</a>
  {sidebar('sidebar')}
  <div className="app-main">
   <header className="topbar">
    <div className="top-actions">
     <IconButton className="menu-button" label="打开导航" aria-haspopup="dialog" aria-expanded={mobile}
      onClick={()=>{lastMenuLink.current=null;setMobile(true);}}><Menu size={18}/></IconButton>
     <div className="breadcrumb">
      <NavLink className="breadcrumb-brand" to={home} aria-label="DNS Manager"><BrandMark/></NavLink>
      <span className="breadcrumb-root">控制台</span>
      <ChevronRight size={12}/><span>{current}</span>
     </div>
    </div>
    <div className="top-actions">
     <IconButton className="open-command" label="搜索页面（Ctrl/Cmd + K）" aria-haspopup="dialog" aria-expanded={command}
      onClick={event=>{commandOpener.current=event.currentTarget;setCommand(true);}}><Search size={17}/></IconButton>
     <ThemeToggle/>
     <IconButton label="退出登录" onClick={async()=>{
      try{await api('/auth/logout',{method:'POST',json:{}});setSession(null);navigate('/login');}
      catch(error){toast.error(errorMessage(error));}
     }}><LogOut size={17}/></IconButton>
    </div>
   </header>
   <main className="content" id="main-content" tabIndex={-1}><Outlet/></main>
  </div>
  <Dialog.Root open={mobile} onOpenChange={setMobile}>
   <Dialog.Portal>
    <Dialog.Overlay className="dialog-overlay"/>
    <Dialog.Content className="sidebar-mobile"
     onFocusCapture={event=>{lastMenuLink.current=event.target.closest('a')?.getAttribute('href')??null;}}
     onCloseAutoFocus={event=>{event.preventDefault();if(document.activeElement===document.body)restoreMenu();}}>
     <Dialog.Title className="sr-only">主导航</Dialog.Title>
     <Dialog.Description className="sr-only">选择管理页面</Dialog.Description>
     <Dialog.Close asChild><IconButton label="关闭导航" style={{alignSelf:'flex-end'}}><X size={18}/></IconButton></Dialog.Close>
     {sidebar('mobile-nav')}
    </Dialog.Content>
   </Dialog.Portal>
  </Dialog.Root>
  <Dialog.Root open={command} onOpenChange={setCommand}>
   <Dialog.Portal>
    <Dialog.Overlay className="dialog-overlay"/>
    <SearchPanel items={items} onSelect={path=>{navigate(path);setCommand(false);closeMenu();}} restoreFocus={()=>{
     if(!restore(commandOpener.current))shell.current?.querySelector<HTMLElement>('.open-command')?.focus();
    }}/>
   </Dialog.Portal>
  </Dialog.Root>
 </div>;
}

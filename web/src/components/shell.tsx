import * as Dialog from '@radix-ui/react-dialog';
import {Command} from 'cmdk';
import {ChevronRight,LogOut,Menu,Search,X} from 'lucide-react';
import {allPages,canVisit,navigation} from '../lib/navigation';
import {useEffect,useState} from 'react';
import {NavLink,Outlet,useLocation,useNavigate} from 'react-router-dom';
import {api,errorMessage} from '../lib/api';
import {useAuth} from '../lib/context';
import {IconButton} from './ui';
import {Brand,BrandMark} from './brand';
import {ThemeToggle} from './theme-toggle';
import {toast} from 'sonner';
export function AppShell(){const{session,setSession}=useAuth();const[mobile,setMobile]=useState(false);const[command,setCommand]=useState(false);const location=useLocation();const navigate=useNavigate();const isAdmin=session?.user.role==='admin'&&!session.domain_id;const items=allPages.filter(item=>canVisit(session,item));const current=items.find(i=>i.to!=='/'&&(location.pathname===i.to||location.pathname.startsWith(i.to+'/')))?.label??'总览';
 useEffect(()=>{const key=(event:KeyboardEvent)=>{if((event.ctrlKey||event.metaKey)&&event.key==='k'){event.preventDefault();setCommand(v=>!v);}};window.addEventListener('keydown',key);return()=>window.removeEventListener('keydown',key);},[]);
 useEffect(()=>{
  if(!mobile)return;
  const phone=window.matchMedia('(max-width:767px)');
  const closeOnResize=()=>{if(!phone.matches)setMobile(false);};
  phone.addEventListener('change',closeOnResize);
  return()=>phone.removeEventListener('change',closeOnResize);
 },[mobile]);
 const home=session?.domain_id?`/domains/${session.domain_id}`:session?.user.role==='domain'?'/domains':'/';
 const sidebar=(cls:string)=><aside className={cls}>
  <NavLink className="brand" to={home} aria-label="DNS Manager" onClick={()=>setMobile(false)}><Brand/></NavLink>
  <div className="instance">你的自部署管理实例</div><nav aria-label="主导航">{navigation.map(group=>{const visible=group.items.filter(i=>items.includes(i));return visible.length>0&&<div key={group.group}><div className="nav-group">{group.group}</div>{visible.map(item=><NavLink key={item.to} to={item.to} end={item.to==='/'} title={item.label} aria-label={item.label} onClick={()=>setMobile(false)} className={({isActive})=>`nav-item ${isActive?'active':''}`}><item.icon size={17}/><span>{item.label}</span></NavLink>)}</div>;})}</nav><div className="sidebar-footer"><span className="avatar">{session?.user.username.slice(0,1).toUpperCase()}</span><div>{session?.user.username}<small>{session?.domain_id?'域名授权会话':isAdmin?'管理员':'受限用户'}</small></div></div></aside>;
 return <div className="app-shell"><a className="sr-only" href="#main-content">跳到主要内容</a>{sidebar('sidebar')}<div className="app-main"><header className="topbar"><div className="top-actions"><IconButton className="menu-button" label="打开导航" onClick={()=>setMobile(true)}><Menu size={18}/></IconButton>
   <div className="breadcrumb">
    <NavLink className="breadcrumb-brand" to={home} aria-label="DNS Manager"><BrandMark/></NavLink>
    <span className="breadcrumb-root">控制台</span>
    <ChevronRight size={12}/><span>{current}</span>
   </div>
  </div><div className="top-actions"><IconButton label="搜索页面（Ctrl/Cmd + K）" onClick={()=>setCommand(true)}><Search size={17}/></IconButton><ThemeToggle/><IconButton label="退出登录" onClick={async()=>{try{await api('/auth/logout',{method:'POST',json:{}});setSession(null);navigate('/login');}catch(error){toast.error(errorMessage(error));}}}><LogOut size={17}/></IconButton></div></header><main className="content" id="main-content"><Outlet/></main></div><Dialog.Root open={mobile} onOpenChange={setMobile}><Dialog.Portal><Dialog.Overlay className="dialog-overlay"/><Dialog.Content className="sidebar-mobile"><Dialog.Title className="sr-only">主导航</Dialog.Title><Dialog.Description className="sr-only">选择管理页面</Dialog.Description><Dialog.Close asChild><IconButton label="关闭导航" style={{alignSelf:'flex-end'}}><X size={18}/></IconButton></Dialog.Close>{sidebar('mobile-nav')}</Dialog.Content></Dialog.Portal></Dialog.Root><Dialog.Root open={command} onOpenChange={setCommand}><Dialog.Portal><Dialog.Overlay className="dialog-overlay"/><Dialog.Content className="command-dialog"><Dialog.Title className="sr-only">搜索页面</Dialog.Title><Dialog.Description className="sr-only">搜索你有权访问的管理页面</Dialog.Description><Command><Command.Input placeholder="搜索页面或操作…" aria-label="搜索页面"/><Command.List className="command-list"><Command.Empty className="command-empty">没有找到匹配页面</Command.Empty>{items.map(item=><Command.Item className="command-item" key={item.to} value={item.label} onSelect={()=>{navigate(item.to);setCommand(false);}}><item.icon size={16}/>{item.label}</Command.Item>)}</Command.List></Command></Dialog.Content></Dialog.Portal></Dialog.Root></div>;
}

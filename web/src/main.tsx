import React,{lazy,Suspense} from 'react';
import ReactDOM from 'react-dom/client';
import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {BrowserRouter,Navigate,Route,Routes,useLocation} from 'react-router-dom';
import {Toaster} from 'sonner';
import {AuthProvider,ThemeProvider,useAuth} from './lib/context';
import {APIError} from './lib/api';
import {AppShell} from './components/shell';
import {LoadingBoundary,EmptyState} from './components/ui';
import {allPages,canVisit} from './lib/navigation';
import './styles.css';
const Update=lazy(()=>import('./pages/update'));
const AuthPage=lazy(()=>import('./pages/auth').then(m=>({default:m.AuthPage})));const DomainLoginPage=lazy(()=>import('./pages/auth').then(m=>({default:m.DomainLoginPage})));const Dashboard=lazy(()=>import('./pages/dashboard').then(m=>({default:m.DashboardPage})));const Accounts=lazy(()=>import('./pages/accounts').then(m=>({default:m.AccountsPage})));const Domains=lazy(()=>import('./pages/domains').then(m=>({default:m.DomainsPage})));const Records=lazy(()=>import('./pages/records').then(m=>({default:m.RecordsPage})));const Objects=lazy(()=>import('./pages/objects').then(m=>({default:m.ObjectsPage})));const Tools=lazy(()=>import('./pages/tools').then(m=>({default:m.ToolsPage})));const Jobs=lazy(()=>import('./pages/jobs').then(m=>({default:m.JobsPage})));const Users=lazy(()=>import('./pages/admin').then(m=>({default:m.UsersPage})));const Security=lazy(()=>import('./pages/admin').then(m=>({default:m.SecurityPage})));const Tokens=lazy(()=>import('./pages/admin').then(m=>({default:m.TokensPage})));const Settings=lazy(()=>import('./pages/admin').then(m=>({default:m.SettingsPage})));const Audit=lazy(()=>import('./pages/admin').then(m=>({default:m.AuditPage})));const Cloudflare=lazy(()=>import('./pages/cloudflare').then(m=>({default:m.CloudflarePage})));
const client=new QueryClient({defaultOptions:{queries:{staleTime:20000,retry:(count,error)=>!(error instanceof APIError&&[401,403,404].includes(error.status))&&count<1,refetchOnWindowFocus:true},mutations:{retry:false}}});
function Protected({admin=false,children}:{admin?:boolean;children:React.ReactNode}){const{session,loading}=useAuth();const location=useLocation();if(loading)return <LoadingBoundary pending><div/></LoadingBoundary>;if(!session)return <Navigate to={'/login?return='+encodeURIComponent(location.pathname+location.search)} replace/>;if(admin&&(session.user.role!=='admin'||session.domain_id))return <EmptyState title="此页面需要管理员权限" description="你的授权范围可从域名列表查看。"/>;return children;}
function App(){
  const {session}=useAuth();
  const pages=allPages.map(item=>{
    const Page=item.page;
    if(!Page)return null;
    return <Route key={item.to} path={item.to} element={canVisit(session,item)?<Page/>:
      <EmptyState title="此会话无权访问该页面" description="请使用具有相应权限的账户登录。"/>}/>;
  });
  return <Suspense fallback={<LoadingBoundary pending><div/></LoadingBoundary>}><Routes><Route path="/login" element={<AuthPage/>}/><Route path="/domain-login" element={<DomainLoginPage/>}/><Route element={<Protected><AppShell/></Protected>}><Route index element={<Dashboard/>}/>{pages}<Route path="accounts" element={<Protected admin><Accounts/></Protected>}/><Route path="domains" element={<Domains/>}/><Route path="domains/:id" element={<Records/>}/><Route path="tools" element={<Tools/>}/><Route path="objects/:kind" element={<Protected admin><Objects/></Protected>}/><Route path="jobs" element={<Jobs/>}/><Route path="jobs/:id" element={<Jobs/>}/><Route path="users" element={<Protected admin><Users/></Protected>}/><Route path="security" element={<Security/>}/><Route path="tokens" element={<Tokens/>}/><Route path="system/update" element={<Protected admin><Update/></Protected>}/><Route path="settings" element={<Protected admin><Settings/></Protected>}/><Route path="audit" element={<Audit/>}/><Route path="cloudflare" element={<Protected admin><Cloudflare/></Protected>}/><Route path="*" element={<EmptyState title="页面不存在" description="从导航选择管理页面。"/>}/></Route></Routes></Suspense>;}
ReactDOM.createRoot(document.getElementById('root')!).render(<React.StrictMode><QueryClientProvider client={client}><AuthProvider><ThemeProvider><BrowserRouter><App/></BrowserRouter><Toaster richColors position="bottom-right"/></ThemeProvider></AuthProvider></QueryClientProvider></React.StrictMode>);

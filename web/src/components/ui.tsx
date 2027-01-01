import * as Dialog from '@radix-ui/react-dialog';
import {AnimatePresence,motion} from 'motion/react';
import {AlertCircle,Check,ChevronLeft,ChevronRight,Copy,Loader2,Plus,RefreshCw,X} from 'lucide-react';
import {Children,cloneElement,isValidElement,useEffect,useId,useLayoutEffect,useReducer,useRef,useState,type ButtonHTMLAttributes,type ReactNode,type ReactElement,type RefObject,type SelectHTMLAttributes} from 'react';
import {useDialogFocus} from '../lib/dialog-focus';
import {APIError,errorMessage} from '../lib/api';
import {toast} from 'sonner';
import {useTheme} from '../lib/context';
function useSystemReducedMotion(){const{reduceMotion}=useTheme();const[value,setValue]=useState(()=>matchMedia('(prefers-reduced-motion: reduce)').matches);useEffect(()=>{const media=matchMedia('(prefers-reduced-motion: reduce)');const update=()=>setValue(media.matches);queueMicrotask(update);media.addEventListener('change',update);return()=>media.removeEventListener('change',update);},[]);return value||reduceMotion;}
export function Button({variant='secondary',pending=false,className='',children,disabled,onClick,...props}:ButtonHTMLAttributes<HTMLButtonElement>&{variant?:'primary'|'secondary'|'ghost'|'danger';pending?:boolean}){
 return <button type="button" {...props} disabled={disabled||pending} className={`btn ${variant} ${className}`} aria-busy={pending||undefined}
  onClick={event=>{
   // WebKit does not focus a tapped button. Dialogs need a real return target.
   if(onClick&&event.currentTarget!==document.activeElement)event.currentTarget.focus({preventScroll:true});
   onClick?.(event);
  }}>
  {pending&&<Loader2 size={16} className="spin" aria-hidden="true"/>}{children}
 </button>;
}
export function IconButton({label,children,className='',...props}:ButtonHTMLAttributes<HTMLButtonElement>&{label:string}){return <Button {...props} variant="ghost" className={`icon-button ${className}`} aria-label={label} title={label}>{children}</Button>;}
export function PageHeader({title,description,action}: {title:string;description?:string;action?:ReactNode}){return <div className="page-header"><div><h1>{title}</h1>{description&&<p>{description}</p>}</div><div className="header-actions">{action}</div></div>;}
export function Badge({children,tone='neutral'}:{children:ReactNode;tone?:string}){return <span className={`badge ${tone}`}><span className="status-dot"/>{children}</span>;}
function selectedLabels({value,children}:SelectHTMLAttributes<HTMLSelectElement>){
 const selected=new Set((Array.isArray(value)?value:[value]).map(String));
 const labels:ReactNode[]=[];
 Children.forEach(children,child=>{
  if(!isValidElement<{value?:string|number;children?:ReactNode}>(child)||child.type!=='option')return;
  const key=String(child.props.value??child.props.children);
  if(key&&selected.has(key))labels.push(<span key={key}>{child.props.children}</span>);
 });
 return labels;
}

export function Field({label,help,error,children,showSelection=false}:{label:string;help?:string;error?:string;children:ReactNode;showSelection?:boolean}){
 const id=useId();
 const described=[help?`${id}-help`:undefined,error?`${id}-error`:undefined].filter(Boolean).join(' ')||undefined;
 const native=isValidElement<Record<string,unknown>>(children)&&typeof children.type==='string'?children:null;
 const control=native?cloneElement(native,{
  'aria-label':native.props['aria-label']??label,
  'aria-describedby':[native.props['aria-describedby'],described].filter(Boolean).join(' ')||undefined,
  'aria-invalid':!!error||undefined,
 }):children;
 const selection=showSelection&&native?.type==='select'?selectedLabels((native as ReactElement<SelectHTMLAttributes<HTMLSelectElement>>).props):[];
 return <label className="field">
  <span className="field-label">{label}</span>
  {control}
  {selection.length>0&&<span className="field-selection" aria-hidden="true">{selection}</span>}
  {help&&<span id={`${id}-help`} className="field-help">{help}</span>}
  {!!error&&<span id={`${id}-error`} className="field-error">{error}</span>}
 </label>;
}

export function ErrorState({error,retry,inline=false}:{error:unknown;retry?:()=>void;inline?:boolean}){
 const permission=error instanceof APIError&&error.status===403;
 const alert=useRef<HTMLDivElement>(null);
 const submission=inline&&!retry;
 useLayoutEffect(()=>{
  const element=alert.current;
  if(!submission||!element||element.closest('[inert],[aria-hidden="true"]'))return;
  element.focus({preventScroll:true});
  element.scrollIntoView?.({block:'nearest',inline:'nearest'});
 },[submission,error]);
 return <div ref={alert} tabIndex={submission?-1:undefined} className={inline?'error-inline':'empty-state'} role="alert">
  <AlertCircle size={inline?18:30}/>
  <div>
   <h3>{permission?'暂无访问权限':'暂时无法完成操作'}</h3>
   <p>{errorMessage(error)}</p>
   {error instanceof APIError&&error.requestId&&<small className="mono">请求编号 {error.requestId}</small>}
  </div>
  {retry&&<Button onClick={retry}><RefreshCw size={15}/>重试</Button>}
 </div>;
}
export function EmptyState({title='还没有内容',description,action}:{title?:string;description?:string;action?:ReactNode}){return <div className="empty-state"><Plus size={28}/><h3>{title}</h3>{description&&<p>{description}</p>}{action}</div>;}
type DrawerProps={open:boolean;onClose:()=>void;title:string;description?:ReactNode;children:ReactNode;footer?:ReactNode};
export function Drawer({open,onClose,title,description,children,footer}:DrawerProps){
 const reduce=useSystemReducedMotion();
 const focus=useDialogFocus();
 return <Dialog.Root open={open} onOpenChange={value=>!value&&onClose()}>
  <AnimatePresence>
   {open&&<Dialog.Portal forceMount>
    <Dialog.Overlay asChild>
     <motion.div className="dialog-overlay" initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} transition={{duration:reduce?0:.18}}/>
    </Dialog.Overlay>
    <Dialog.Content asChild {...focus}>
     <motion.section className="drawer" initial={{opacity:reduce?0:1,x:reduce?0:48}} animate={{opacity:1,x:0}} exit={{opacity:0,x:reduce?0:48}} transition={{duration:reduce?0:.22}}>
      <div className="drawer-header">
       <div><Dialog.Title>{title}</Dialog.Title><Dialog.Description>{description??'查看并确认配置后保存。'}</Dialog.Description></div>
       <Dialog.Close asChild><IconButton label="关闭面板"><X size={18}/></IconButton></Dialog.Close>
      </div>
      <div className="drawer-body" tabIndex={-1}>{children}</div>
      {footer&&<div className="drawer-footer">{footer}</div>}
     </motion.section>
    </Dialog.Content>
   </Dialog.Portal>}
  </AnimatePresence>
 </Dialog.Root>;
}

type ConfirmProps={open:boolean;onClose:()=>void;title:string;description:ReactNode;onConfirm:()=>void;confirmLabel?:string;pending?:boolean;danger?:boolean;error?:unknown};
export function Confirm({open,onClose,title,description,onConfirm,confirmLabel,pending=false,danger=false,error}:ConfirmProps){
 const focus=useDialogFocus();
 return <Dialog.Root open={open} onOpenChange={v=>!v&&onClose()}>
  <Dialog.Portal>
   <Dialog.Overlay className="dialog-overlay"/>
   <Dialog.Content className="confirm-dialog" {...focus}>
    <Dialog.Title>{title}</Dialog.Title>
    <Dialog.Description>{description}</Dialog.Description>
    {!!error&&<ErrorState inline error={error}/>}
    <div className="form-actions">
     <Button onClick={onClose} disabled={pending}>取消</Button>
     <Button variant={danger?'danger':'primary'} onClick={onConfirm} pending={pending}>{confirmLabel??(danger?'确认删除':'确认操作')}</Button>
    </div>
   </Dialog.Content>
  </Dialog.Portal>
 </Dialog.Root>;
}
export function CopyButton({value,label='复制'}:{value:string;label?:string}){const[copied,setCopied]=useState(false);return <IconButton label={label} onClick={async()=>{try{await navigator.clipboard.writeText(value);setCopied(true);setTimeout(()=>setCopied(false),1800);}catch{toast.error('无法复制，请选择文本后手动复制');}}}>{copied?<Check size={15}/>:<Copy size={15}/>}</IconButton>;}
type PaginationProps={
 page:number;
 total?:number;
 pageSize?:number;
 onPage:(n:number)=>void;
 startRef?:RefObject<HTMLElement|null>;
 resetDrawer?:boolean;
};
export function Pagination({page,total,pageSize=50,onPage,startRef,resetDrawer}:PaginationProps){
 const pager=useRef<HTMLDivElement>(null);
 function move(next:number){
  // Move before onPage, since a pending request can unmount this pager.
  const drawer=resetDrawer?pager.current?.closest<HTMLElement>('.drawer-body'):null;
  if(drawer){
   drawer.tabIndex=-1;
   drawer.focus({preventScroll:true});
   drawer.scrollTop=0;
  }else if(startRef?.current){
   startRef.current.focus({preventScroll:true});
   startRef.current.scrollIntoView?.({block:'start',inline:'nearest'});
  }
  onPage(next);
 }
 return <div className="pagination" ref={pager}>
  <span>{total===undefined?'总数由平台按需返回':`共 ${total} 条`}</span>
  <div>
   <IconButton label="上一页" disabled={page<=1} onClick={()=>move(page-1)}><ChevronLeft size={17}/></IconButton>
   <span aria-live="polite">第 {page} 页</span>
   <IconButton label="下一页" disabled={total!==undefined&&page*pageSize>=total} onClick={()=>move(page+1)}><ChevronRight size={17}/></IconButton>
  </div>
 </div>;
}
type TidePhase='waiting'|'skeleton'|'revealing'|'ready';
function tideReducer(state:TidePhase,next:TidePhase|((phase:TidePhase)=>TidePhase)){return typeof next==='function'?next(state):next;}
export function LightTideSkeleton({rows=6,revealing=false,onFinish}:{rows?:number;revealing?:boolean;onFinish?:()=>void}){return <div aria-hidden="true" className={`light-tide ${revealing?'tide-reveal':''}`} onAnimationEnd={e=>{if(e.target===e.currentTarget&&['tide-out','fade-out'].includes(e.animationName))onFinish?.();}}><div className="skeleton-head"/>{Array.from({length:rows},(_,i)=><div className="skeleton-row" key={i}><i/><i/><i/><i/></div>)}</div>;}
export function InlinePending({children='正在刷新'}:{children?:ReactNode}){return <span className="inline-pending" role="status"><Loader2 size={14} className="spin"/>{children}</span>;}
export function TaskProgress({completed,total,label}:{completed:number;total:number;label?:string}){const value=total>0?Math.min(100,Math.max(0,completed/total*100)):0;return <div><span className="sub">{label??'任务进度'} · {completed} / {total}</span><div className="progress-track" role="progressbar" aria-label={label??'任务进度'} aria-valuemin={0} aria-valuemax={total||1} aria-valuenow={completed}><i style={{width:`${value}%`}}/></div></div>;}
export function LoadingBoundary({pending,error,hasData=false,retry,children,rows=6,requestKey='',cancelled=false}:{pending:boolean;error?:unknown;hasData?:boolean;retry?:()=>void;children:ReactNode;rows?:number;requestKey?:string;cancelled?:boolean}){
 const[phase,dispatch]=useReducer(tideReducer,pending&&!hasData?'waiting':'ready');const reduce=useSystemReducedMotion();const container=useRef<HTMLDivElement>(null);const[paused,setPaused]=useState(false);const generation=useRef(0);
 useEffect(()=>{const current=++generation.current;let timer:ReturnType<typeof setTimeout>|undefined;const next=(state:TidePhase)=>{if(generation.current===current)dispatch(state);};if(error||cancelled){next('ready');}else if(pending&&!hasData){next('waiting');timer=setTimeout(()=>next('skeleton'),150);}else if(pending&&hasData){next('ready');}else if(!pending){dispatch(phase=>phase==='skeleton'?'revealing':phase==='waiting'?'ready':phase);}return()=>{if(generation.current===current)generation.current=current+1;clearTimeout(timer);};},[pending,hasData,error,cancelled,requestKey]);
 useEffect(()=>{if(phase!=='revealing')return;const timer=setTimeout(()=>dispatch('ready'),reduce?150:520);return()=>clearTimeout(timer);},[phase,reduce]);
 useEffect(()=>{let visible=true;const update=()=>setPaused(document.hidden||!document.hasFocus()||!visible);const observer=new IntersectionObserver(entries=>{visible=entries[0]?.isIntersecting??true;update();});if(container.current)observer.observe(container.current);document.addEventListener('visibilitychange',update);window.addEventListener('blur',update);window.addEventListener('focus',update);return()=>{observer.disconnect();document.removeEventListener('visibilitychange',update);window.removeEventListener('blur',update);window.removeEventListener('focus',update);};},[]);
 const initialPending=pending&&!hasData&&!cancelled;const revealing=!initialPending&&(phase==='skeleton'||phase==='revealing')&&!error&&!cancelled;const overlay=!error&&!cancelled&&(initialPending&&phase==='skeleton'||revealing);
 return <div className={`loading-boundary ${paused?'motion-paused':''} ${reduce?'motion-reduced':''}`} ref={container} aria-busy={pending&&!cancelled} data-phase={cancelled?'cancelled':error?'error':initialPending?phase:revealing?'revealing':'ready'}>{!!error&&!hasData?<ErrorState error={error} retry={retry}/>:cancelled&&!hasData?<EmptyState title="已取消加载" action={retry&&<Button onClick={retry}>重新加载</Button>}/>:<>{!!error&&hasData&&<ErrorState inline error={error} retry={retry}/>}<div className={initialPending?'loading-content hidden-content':'loading-content'} inert={initialPending||revealing}>{children}</div>{overlay&&<LightTideSkeleton rows={rows} revealing={revealing} onFinish={()=>dispatch('ready')}/>}</>}<span className="sr-only" role="status">{cancelled?'加载已取消':error?'加载失败':pending?hasData?'正在刷新':'正在加载':'内容已就绪'}</span></div>;
}

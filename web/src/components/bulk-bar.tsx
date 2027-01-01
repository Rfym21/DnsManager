import {useLayoutEffect,useRef,type InputHTMLAttributes,type ReactNode} from 'react';

export function SelectAll({partial,...props}:InputHTMLAttributes<HTMLInputElement>&{partial:boolean}){
 const input=useRef<HTMLInputElement>(null);
 useLayoutEffect(()=>{
  if(input.current)input.current.indeterminate=partial&&!props.checked;
 },[partial,props.checked]);
 return <input {...props} type="checkbox" ref={input}/>;
}

export function BulkBar({children}:{children:ReactNode}){
 const bar=useRef<HTMLDivElement>(null);
 useLayoutEffect(()=>{
  const el=bar.current;
  const main=el?.closest('main');
  if(!el||!main)return;
  // The first selection inserts this toolbar above the table. Keep the
  // checkbox under the pointer, even when it is halfway down a long list.
  const height=el.getBoundingClientRect().height;
  if(!height)return;
  main.style.setProperty('--bulk-height',height+'px');
  window.scrollBy(0,height);
  return ()=>{
   main.style.removeProperty('--bulk-height');
   window.scrollBy(0,-height);
  };
 },[]);
 return <div className="bulk-toolbar" ref={bar}>
  <div className="bulk-bar" role="group" aria-label="已选项目工具栏">{children}</div>
 </div>;
}

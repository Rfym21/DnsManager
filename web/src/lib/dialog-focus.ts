import {useRef} from 'react';

// These controlled dialogs have no Radix Trigger. Remember the actual opener
// before auto-focus, including a button inside a parent drawer.
export function useDialogFocus(){
 const opener=useRef<HTMLElement|null>(null);
 return {
  onOpenAutoFocus(){
   const active=document.activeElement;
   opener.current=active instanceof HTMLElement&&active!==document.body?active:null;
  },
  onCloseAutoFocus(event:Event){
   event.preventDefault();
   // Strict Mode can run the cleanup while the same focus scope is mounted.
   if(event.target instanceof HTMLElement&&event.target.isConnected)return;
   if(document.activeElement&&document.activeElement!==document.body)return;
   const target=opener.current;
   if(target?.isConnected&&!target.matches(':disabled')&&!target.closest('[inert]')){
    target.focus({preventScroll:true});
   }
   if(document.activeElement===document.body){
    const fallback=document.querySelector<HTMLElement>('[role=dialog]:not([aria-hidden=true])')??document.getElementById('main-content');
    fallback?.focus({preventScroll:true});
   }
  },
 };
}

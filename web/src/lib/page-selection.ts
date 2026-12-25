import {useState} from 'react';
import {useLocation} from 'react-router-dom';

// History navigation bypasses the pagination and filter callbacks. Reconcile before
// rendering any action, including when a refresh moves rows off the current page.
export function usePageSelection(rows?: readonly {id?:string}[]) {
  const {pathname,search}=useLocation();
  const page=pathname+search;
  const [selection,setSelection]=useState<{page:string;ids:string[]}>({page,ids:[]});
  const visible=new Set(rows?.map(row=>row.id));
  const ids=selection.page===page?selection.ids.filter(id=>visible.has(id)):[];
  const changed=selection.page!==page||ids.length!==selection.ids.length;
  if(changed)setSelection({page,ids});
  return [changed?ids:selection.ids,(next:string[])=>setSelection({page,ids:next})] as const;
}

// A refresh may narrow the selection while the confirmation is open. Never
// reuse a confirmation for a different selection, even if the count matches.
export function useSelectionConfirmation(ids:string[]) {
  const [request,setRequest]=useState<{ids:string[];operation:string}>();
  const operation=ids.length&&request?.ids===ids?request.operation:undefined;
  function confirm(next?:string){setRequest(next?{ids,operation:next}:undefined);}
  return [operation,confirm] as const;
}

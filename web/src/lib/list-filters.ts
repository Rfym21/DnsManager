import {useLayoutEffect,useRef} from 'react';
import {useSearchParams} from 'react-router-dom';

export function useListFilters(clearSelection?:()=>void){
  const [params,setParams]=useSearchParams();
  // Router updates can share a render. Merge edits made before the next navigation commits.
  const latest=useRef(params);
  useLayoutEffect(()=>{latest.current=params;},[params]);

  function navigate(next:URLSearchParams,replace=false){
    clearSelection?.();
    latest.current=next;
    setParams(next,{replace});
  }
  function filter(key:string,value:string){
    const next=new URLSearchParams(latest.current);
    if(value)next.set(key,value);
    else next.delete(key);
    next.delete('page');
    navigate(next,true);
  }
  function setPage(page:number){
    const next=new URLSearchParams(latest.current);
    next.set('page',String(page));
    navigate(next);
  }
  return {params,page:Number(params.get('page')??1),filter,setPage,clearFilters:()=>navigate(new URLSearchParams())};
}

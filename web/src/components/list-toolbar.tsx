import {useId,useState,type ReactNode} from 'react';
import {RefreshCw,SlidersHorizontal,X} from 'lucide-react';
import {Button} from './ui';

type Props={
  search:ReactNode;
  children:ReactNode;
  active:(string|boolean|null)[];
  label?:string;
  actions?:ReactNode;
} & ({refresh:()=>void;pending:boolean}|{clear:()=>void});

export function ListToolbar(props:Props){
  const [open,setOpen]=useState(false);
  const id=useId();
  const count=props.active.filter(Boolean).length;
  const label=props.label??'筛选';
  return <div className="list-toolbar">
    <div className="toolbar list-filters">
      {props.search}
      <Button className="filter-toggle" aria-expanded={open} aria-controls={id}
        aria-label={count?`${label}，已启用 ${count} 项`:label} onClick={()=>setOpen(!open)}>
        {count?<span>{count}</span>:<SlidersHorizontal size={16}/>}筛选
      </Button>
      {/* Keep a focused desktop filter visible if its container narrows. */}
      <div id={id} className="filter-fields" onFocus={()=>setOpen(true)}>{props.children}</div>
      {'refresh' in props?
        <Button className="filter-action" aria-label="刷新" onClick={props.refresh} pending={props.pending}>
          <RefreshCw size={16}/><span>刷新</span>
        </Button>:
        <Button className="filter-action" aria-label="清除筛选" onClick={props.clear}><X size={16}/><span>清除筛选</span></Button>}
      {props.actions&&<div className="filter-actions">{props.actions}</div>}
    </div>
  </div>;
}

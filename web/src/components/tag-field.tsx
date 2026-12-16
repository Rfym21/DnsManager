import {useRef, useState} from 'react';
import {X} from 'lucide-react';

function splitTags(text:string) {
  return Array.from(new Set(text.split(/[\s,，;；、]+/u).filter(Boolean)));
}

export function TagField({label,value,required,onChange}:{label:string;value:string;required?:boolean;onChange:(value:string)=>void}) {
  const tags=splitTags(value);
  const [draft,setDraft]=useState('');
  const [editing,setEditing]=useState<number>();
  const input=useRef<HTMLInputElement>(null);
  function commit(text:string) {
    const next=splitTags(text);
    if(next.length){
      const result=[...tags];
      result.splice(editing??tags.length,editing===undefined?0:1,...next);
      onChange(Array.from(new Set(result)).join(','));
    }
    setEditing(undefined);
    setDraft('');
  }
  return <div className="field">
    <span className="field-label">{label} · {tags.length}</span>
    <div className="tag-input">
      {tags.map((tag,index)=><span className="tag-item" key={tag}>
        <button type="button" aria-label={'编辑 '+tag} onClick={()=>{setEditing(index);setDraft(tag);input.current?.focus();input.current?.select();}}>{tag}</button>
        <button type="button" aria-label={'移除 '+tag} onClick={()=>onChange(tags.filter(item=>item!==tag).join(','))}><X size={14}/></button>
      </span>)}
      <input ref={input} aria-label={label} value={draft} required={required&&!tags.length}
        placeholder={tags.length?'继续添加':'输入或粘贴多个值'} onChange={event=>setDraft(event.target.value)}
        onBlur={()=>commit(draft)} onPaste={event=>{
          event.preventDefault();
          const field=event.currentTarget;
          commit(draft.slice(0,field.selectionStart??0)+event.clipboardData.getData('text')+draft.slice(field.selectionEnd??draft.length));
        }} onKeyDown={event=>{
          if(event.nativeEvent.isComposing)return;
          if(['Enter',',','，',';','；',' '].includes(event.key)){event.preventDefault();commit(draft);}
          if(event.key==='Escape'&&draft){event.stopPropagation();setDraft('');setEditing(undefined);}
          if(event.key==='Backspace'&&!draft&&tags.length)onChange(tags.slice(0,-1).join(','));
        }}/>
    </div>
    <span className="field-help">回车添加，点击标签编辑。支持逗号、空格或换行分隔。</span>
  </div>;
}

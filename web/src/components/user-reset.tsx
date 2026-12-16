import {useState} from 'react';
import {useMutation} from '@tanstack/react-query';
import {toast} from 'sonner';
import {api} from '../lib/api';
import {useAuth} from '../lib/context';
import type {User} from '../lib/types';
import {Button,Drawer,ErrorState,Field} from './ui';
export function UserReset({user}:{user:User}){
 const{session,setSession}=useAuth();const[open,setOpen]=useState(false);const[value,setValue]=useState('');
 const mutation=useMutation({mutationFn:()=>api('/users/'+user.id+'/password',{method:'POST',json:{new_password:value}}),onSuccess:()=>{setOpen(false);setValue('');toast.success('密码已重置，用户需要重新登录');if(session?.user.id===user.id)setSession(null);}});
 return <><Button onClick={()=>{setOpen(true);setValue('');mutation.reset();}}>重置密码</Button><Drawer open={open} onClose={()=>!mutation.isPending&&setOpen(false)} title={'重置密码 · '+user.username} description="保存后撤销此用户的全部会话和 API 凭据。动态口令设置保留。" footer={<Button variant="primary" pending={mutation.isPending} type="submit" form={'reset-'+user.id}>重置并撤销凭据</Button>}><form id={'reset-'+user.id} onSubmit={e=>{e.preventDefault();mutation.mutate();}}>{mutation.error&&<ErrorState inline error={mutation.error}/>}<Field label="新的登录密码" help="12至72字节。"><input required minLength={12} maxLength={72} type="password" autoComplete="new-password" value={value} onChange={e=>setValue(e.target.value)}/></Field></form></Drawer></>;
}

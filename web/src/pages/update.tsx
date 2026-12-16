import {useState} from 'react';
import {useMutation,useQuery} from '@tanstack/react-query';
import {Download,RefreshCw} from 'lucide-react';
import {api} from '../lib/api';
import {Badge,Button,Confirm,ErrorState,PageHeader} from '../components/ui';

type Release={current:string;latest:string;available:boolean;restart_required:boolean;platform:string;notes:string;package:string};

export default function UpdatePage(){
  const [confirm,setConfirm]=useState('');
  const check=useQuery({queryKey:['system-update'],queryFn:({signal})=>api<Release>('/system/update',{signal}),retry:false,refetchOnWindowFocus:false});
  const install=useMutation({
    mutationFn:(version:string)=>api<Release>('/system/update',{method:'POST',json:{version}}),
    onSuccess:()=>{setConfirm('');void check.refetch();},
  });
  const release=install.data??check.data;
  return <>
    <PageHeader title="在线更新" action={<Button pending={check.isFetching} disabled={install.isPending} onClick={()=>check.refetch()}><RefreshCw size={16}/>检查更新</Button>}/>
    {check.isError&&<ErrorState error={check.error} retry={()=>check.refetch()}/>}
    {check.isPending&&<p role="status">正在获取最新发布版本…</p>}
    {release&&<section className="card release-card">
      <div className="toolbar"><h2>DNS Manager {release.current}</h2><Badge>{release.platform}</Badge></div>
      {release.restart_required?<p role="status">已安装 {release.latest}。请停止 API 和 Worker，运行 dnsmgr migrate，再启动两个服务。</p>:<>
        <p>最新稳定版 {release.latest}</p>
        {release.current==='dev'?<p>开发构建仅支持检查版本。</p>:release.available?
          <Button variant="primary" disabled={check.isFetching||check.isError} onClick={()=>setConfirm(release.latest)}><Download size={16}/>安装 {release.latest}</Button>:
          <p role="status">当前版本已是最新。</p>}
        {release.notes&&<><h3>更新说明</h3><p className="release-notes">{release.notes}</p></>}
      </>}
    </section>}
    <Confirm open={!!confirm} title={'安装 '+confirm} pending={install.isPending} error={install.error}
      description="请先备份数据库和主密钥。系统会校验下载包，替换可执行文件并保留上一版。安装后需手动迁移数据库并重启服务。"
      onClose={()=>{if(!install.isPending){install.reset();setConfirm('');}}} onConfirm={()=>install.mutate(confirm)}/>
  </>;
}

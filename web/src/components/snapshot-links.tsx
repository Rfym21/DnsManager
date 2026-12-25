import {Link} from 'react-router-dom';
import {useAuth} from '../lib/context';
import type {Domain} from '../lib/types';

export function SnapshotLinks({domain,tabs=false}:{domain?:Domain;tabs?:boolean}){
  const {session}=useAuth();
  if(!session||session.domain_id||!domain?.permissions?.includes('dns:read')||domain.permissions.includes('dns:restricted'))return null;
  const query='?domainId='+encodeURIComponent(domain.id);
  const style=tabs?'tab':'btn ghost';
  return <><Link className={style} to={'/snapshots'+query}>快照</Link>{!domain.hidden&&<Link className={style} to={'/topology'+query}>拓扑</Link>}</>;
}

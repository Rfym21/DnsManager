import type {Account,Domain} from './types';

type AccountChoice=Pick<Account,'id'|'name'|'provider'>;
type DomainChoice=Pick<Domain,'id'|'name'|'provider'|'account_id'>;

function duplicates(values:Iterable<string>) {
  const seen=new Set<string>();
  const repeated=new Set<string>();
  for(const value of values) {
    const key=value.trim().toLowerCase();
    if(seen.has(key))repeated.add(key);
    seen.add(key);
  }
  return repeated;
}

function choiceLabels(items:readonly (AccountChoice|DomainChoice)[],showProvider:boolean) {
  const names=duplicates(items.map(item=>item.name));
  const labels=new Map<string,string>();
  for(const {id,name,provider} of items) {
    const withProvider=showProvider||names.has(name.trim().toLowerCase());
    labels.set(id,withProvider&&provider?`${name} · ${provider}`:name);
  }
  const repeated=duplicates(labels.values());
  for(const item of items) {
    const label=labels.get(item.id)!;
    if(!repeated.has(label.trim().toLowerCase()))continue;
    const account='account_id' in item?item.account_id:item.id;
    labels.set(item.id,`${label} · 账户 ${account}`);
  }
  return labels;
}

// Use only the identifiers already visible to the current session.
export function domainLabels(domains:readonly DomainChoice[],showProvider=false) {
  const labels=choiceLabels(domains,showProvider);
  const repeated=duplicates(labels.values());
  for(const [id,label] of labels) {
    if(repeated.has(label.trim().toLowerCase()))labels.set(id,`${label} · 域名 ID ${id}`);
  }
  return labels;
}

export function accountLabels(accounts:readonly AccountChoice[],showProvider=false) {
  return choiceLabels(accounts,showProvider);
}

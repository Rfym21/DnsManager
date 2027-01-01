import {expect,it} from 'vitest';
import {accountLabels,domainLabels} from './domain-labels';

const zone={id:'z1',name:'example.test',provider:'cloudflare',account_id:'a'};

it('keeps a unique domain concise unless the platform is requested',()=>{
  expect(domainLabels([zone]).get('z1')).toBe('example.test');
  expect(domainLabels([zone],true).get('z1')).toBe('example.test · cloudflare');
});

it('distinguishes providers, accounts and repeated zones without relying on list order',()=>{
  const domains=[zone,{...zone,id:'z2',name:'EXAMPLE.test',provider:'dnspod'},
    {...zone,id:'z3',account_id:'b'},{...zone,id:'z4',account_id:'b'}];
  const labels=domainLabels(domains);
  expect(labels.get('z1')).toBe('example.test · cloudflare · 账户 a');
  expect(labels.get('z2')).toBe('EXAMPLE.test · dnspod');
  expect(labels.get('z3')).toBe('example.test · cloudflare · 账户 b · 域名 ID z3');
  expect(new Set(labels.values()).size).toBe(domains.length);
  expect(domainLabels(domains.reverse())).toEqual(labels);
});

it('disambiguates same-name accounts with identifiers, never free-form remarks',()=>{
  const accounts=['ac1','ac2'].map(id=>({id,name:'主站',provider:'cloudflare',remark:'内部备注'}));
  const labels=accountLabels(accounts);
  expect([...labels.values()]).toEqual(['主站 · cloudflare · 账户 ac1','主站 · cloudflare · 账户 ac2']);
});

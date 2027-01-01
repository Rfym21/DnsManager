import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {cleanup,fireEvent,render,screen,within} from '@testing-library/react';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {ChangeByName} from './change-by-name';

const prefix='north-america-customer-gateway-001-west-backup-edge-12.regional-service-production.';
const domains=['src','dst','other'].map((id,i)=>{
  const name=prefix+(i===1?'beta':'alfa')+'.test';
  return {id,name,ascii_name:name,account_id:'ac'+i,provider_domain_id:'ext'+i,provider:i===2?'dnspod':'cloudflare',category:'',remark:''};
});
const value='one   two    three';

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

function openForm(){
  const previews:string[][]=[];
  const batches:string[][]=[];
  vi.stubGlobal('fetch',vi.fn(async(url:string,init:RequestInit)=>{
    const body=JSON.parse(String(init.body));
    if(url==='/api/v1/record-changes/preview'){
      previews.push(body.domain_ids);
      return Response.json({items:domains.filter(d=>body.domain_ids.includes(d.id)).map(d=>({
        domain_id:d.id,domain_name:d.name,
        records:[{id:d.id+'-1',name:body.name,type:body.type,value:body.value,line:'default',ttl:300}],
      }))});
    }
    if(url==='/api/v1/record-batches'){
      batches.push(body.domain_ids);
      return Response.json({job:{id:'job-'+body.domain_ids[0]}});
    }
    throw new Error('unexpected request');
  }));
  render(<QueryClientProvider client={new QueryClient()}><MemoryRouter><ChangeByName domains={domains}/></MemoryRouter></QueryClientProvider>);
  fireEvent.click(screen.getByRole('button',{name:'按主机名跨域名改值'}));
  const choices=within(screen.getByRole('group',{name:/快捷改值域名/})).getAllByRole('checkbox');
  fireEvent.change(screen.getByLabelText('新的记录类型'),{target:{value:'TXT'}});
  fireEvent.change(screen.getByLabelText('新记录值'),{target:{value}});
  return {choices,previews,batches};
}

it('选择前显示完整域名并区分同名平台，变更勾选后必须重新预览',async()=>{
  const {choices,previews,batches}=openForm();
  const labels=choices.map(c=>c.closest('label')!.textContent!);
  expect(new Set(labels).size).toBe(3);
  expect(labels[0]).toContain('cloudflare');
  expect(labels[2]).toContain('dnspod');
  choices.forEach((choice,i)=>{
    expect(labels[i]).toContain(domains[i].name);
    expect(choice).toHaveAccessibleName(labels[i]);
  });
  const preview=screen.getByRole('button',{name:'预览匹配记录'});
  expect(preview).toBeDisabled();
  fireEvent.click(choices[2]);
  fireEvent.click(choices[0]);
  fireEvent.click(preview);
  await screen.findByText('确认并提交任务');
  expect(previews).toEqual([['src','other']]);
  expect(screen.getAllByRole('heading').map(el=>el.textContent)).toEqual([labels[0],labels[2]]);
  const records=document.querySelectorAll('.change-preview .record-value');
  expect(Array.from(records,el=>el.textContent)).toEqual([value,value]);
  fireEvent.click(choices[0]);
  expect(choices[2]).toBeChecked();
  expect(screen.queryByText('确认并提交任务')).toBeNull();
  fireEvent.click(preview);
  expect(await screen.findByRole('heading')).toHaveTextContent(labels[2]);
  expect(previews).toEqual([['src','other'],['other']]);
  expect(batches).toHaveLength(0);
});

it('同名域名分别提交并保留与所选平台对应的结果链接',async()=>{
  const {choices,batches}=openForm();
  fireEvent.click(choices[0]);
  fireEvent.click(choices[2]);
  fireEvent.click(screen.getByText('预览匹配记录'));
  fireEvent.click(await screen.findByText('确认并提交任务'));
  const dialog=within(await screen.findByRole('dialog',{name:'提交跨域名改值'}));
  fireEvent.click(dialog.getByRole('button',{name:'确认操作'}));
  const links=await screen.findAllByRole('link',{name:'查看执行任务'});
  expect(batches).toEqual([['src'],['other']]);
  expect(links).toHaveLength(2);
  [0,2].forEach((i,n)=>{
    expect(links[n]).toHaveAttribute('href','/jobs/job-'+domains[i].id);
    expect(links[n].closest('p')).toHaveTextContent(choices[i].closest('label')!.textContent!);
  });
});

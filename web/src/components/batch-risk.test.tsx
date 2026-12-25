import {cleanup, fireEvent, render, screen, waitFor, within} from '@testing-library/react';
import {MemoryRouter} from 'react-router-dom';
import {afterEach, expect, it, vi} from 'vitest';
import {SearchBatch} from './search-batch';

const domain = {id:'d', name:'example.test', ascii_name:'example.test', account_id:'a', provider_domain_id:'p', provider:'cloudflare', category:'', remark:''};
const record = {id:'mx1',type:'MX',name:'mail',ttl:300,value:'mail.example.test',priority:1,enabled:true,proxied:false};

async function openReview(expired = false) {
  const writes: {key: string | null; json: Record<string, unknown>}[] = [];
  vi.stubGlobal('fetch', vi.fn(async (url:string, init:RequestInit) => {
    if (url.endsWith('/capabilities')) return Response.json({capabilities:{record_types:['MX']},lines:[],min_ttl:1});
    if (url !== '/api/v1/record-batches') throw new Error('unexpected request');
    const json = JSON.parse(String(init.body));
    writes.push({key: new Headers(init.headers).get('Idempotency-Key'), json});
    if (json.risk_confirmation) return Response.json({job:{id:'queued'}});
    return Response.json({code:'batch_risk_confirmation_required',message:'高风险批次',batch_risk:{
      confirmation:'opaque-review-data', expires_at:new Date(Date.now()+(expired?-1:60000)).toISOString(),
      domains:[{domain_id:domain.id,domain:domain.name,reasons:['涉及关键 MX 记录'],groups:[{name:'mail',line:'default',type:'MX',operation:'delete'}]}],
    }},{status:422});
  }));
  render(<MemoryRouter><SearchBatch domain={domain} records={[record]} canWrite/></MemoryRouter>);
  fireEvent.click(screen.getByLabelText('选择搜索记录 example.test MX mail'));
  fireEvent.click(screen.getByText('编辑已选 1 条'));
  const submit=await screen.findByText('确认 1 条变更');
  await waitFor(()=>expect(submit).toBeEnabled());
  fireEvent.change(screen.getByLabelText('搜索结果批量操作'),{target:{value:'delete'}});
  fireEvent.click(submit);
  const dialog = within(await screen.findByRole('dialog',{name:'确认高风险批次'}));
  expect(dialog.getByText('涉及关键 MX 记录')).toBeVisible();
  expect(dialog.getByText('删除')).toBeVisible();
  expect(dialog.getByText('mail')).toBeVisible();
  expect(dialog.getByText('确认高风险变更')).toBeDisabled();
  expect(writes).toHaveLength(1);
  return {dialog,writes};
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();});

it('高风险搜索批次仅经复核与确认后附加凭据，保留幂等键和全部原始参数',async()=>{
  const {dialog,writes} = await openReview();
  fireEvent.click(dialog.getByRole('checkbox'));
  fireEvent.click(dialog.getByText('确认高风险变更'));
  expect(await screen.findByText('查看真实任务结果')).toHaveAttribute('href','/jobs/queued');
  expect(writes[0].key).toBeTruthy();
  expect(writes[0].json.risk_confirmation).toBeUndefined();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual({key:writes[0].key,json:{...writes[0].json,risk_confirmation:'opaque-review-data'}});
});

it('取消复核会保留草稿且不会重发批次',async()=>{
  const {dialog,writes} = await openReview();
  fireEvent.click(dialog.getByText('取消本次提交'));
  expect(await screen.findByText('已取消高风险批次')).toBeVisible();
  expect(screen.getByLabelText('搜索结果批量操作')).toHaveValue('delete');
  expect(writes).toHaveLength(1);
});

it('过期确认无法使用',async()=>{
  const {dialog,writes}=await openReview(true);
  expect(await dialog.findByRole('alert')).toHaveTextContent('确认已过期');
  expect(dialog.getByText('确认高风险变更')).toBeDisabled();
  expect(writes).toHaveLength(1);
});

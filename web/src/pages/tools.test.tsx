import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {cleanup,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {MemoryRouter,Route,Routes} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import {ToolsPage} from './tools';

const domains=['east','west','north'].map(id=>({
  id,name:'same.test',account_id:'account-'+id,provider:'cloudflare',permissions:['dns:read','dns:write'],
}));
const rows=Array.from({length:51},(_,i)=>({
  name:'host-'+(i+1),type:'TXT',value:'one  two\nthree',ttl:300,enabled:true,proxied:false,
}));

function mount(){
  const writes:{domain_ids:string[];records:typeof rows}[]=[];
  const client=new QueryClient({defaultOptions:{queries:{retry:false,staleTime:Infinity}}});
  client.setQueryData(['domains','tools'],{items:domains});
  vi.stubGlobal('fetch',async(input:string,init:RequestInit)=>{
    const path=new URL(input,'https://local.test').pathname;
    switch(path){
      case '/api/v1/record-imports/preview':return Response.json({
        source:{filename:'records.xlsx',sheet:'Sheet1',domain_id:'west',domain_name:'same.test',rows:rows.length},
        items:rows.map((row,i)=>({...row,valid:i!==50,source_row:i+2,line_name:'默认'})),issues:[],warnings:[],
      });
      case '/api/v1/record-batches':
        writes.push(JSON.parse(String(init.body)));
        return Response.json({job:{id:'mock-job'}});
      case '/api/v1/domains/east/records':return Response.json({items:[{...rows[0],id:'first'}]});
      case '/api/v1/domains/west/records':return Response.json({items:[]});
      case '/api/v1/domains/north/records':return Response.json({message:'域名暂时不可用'},{status:503});
      default:throw new Error('Unexpected request '+path);
    }
  });
  render(<QueryClientProvider client={client}><MemoryRouter initialEntries={['/tools']}>
    <Routes><Route path="/tools" element={<ToolsPage/>}/><Route path="/jobs/:id" element={<p>已提交</p>}/></Routes>
  </MemoryRouter></QueryClientProvider>);
  return writes;
}

afterEach(()=>{
  cleanup();
  vi.unstubAllGlobals();
});

it('同名域的勾选、Excel 选项和预览标明账户，跨页保留错误行号，提交只含该账户的有效行',async()=>{
  const writes=mount();
  fireEvent.click(screen.getByRole('checkbox',{name:/account-east/}));
  const target=screen.getByLabelText('Excel 导入目标域名');
  const west=within(target).getByRole('option',{name:/account-west/});
  expect(west).toHaveValue('west');
  fireEvent.change(target,{target:{value:'west'}});
  await waitFor(()=>expect(target.closest('.field')?.querySelector('.field-selection')).toHaveTextContent(west.textContent!));
  fireEvent.change(screen.getByLabelText('读取文件'),{target:{files:[new File(['fixture'],'records.xlsx')]}});
  const heading=await screen.findByRole('heading',{name:'3. 确认范围与变更'});
  const preview=heading.closest('section')!;
  expect(preview).toHaveTextContent(west.textContent!);
  expect(preview).not.toHaveTextContent('account-east');
  expect(preview.querySelectorAll('tbody tr')).toHaveLength(50);
  expect(preview.querySelector('.record-value')?.textContent).toBe(rows[0].value);
  fireEvent.click(within(preview).getByLabelText('下一页'));
  await waitFor(()=>expect(heading).toHaveFocus());
  expect(preview.querySelectorAll('tbody tr')).toHaveLength(1);
  expect(preview).toHaveTextContent('第 52 行有错误');
  fireEvent.click(within(preview).getByText('提交 50 项变更'));
  await screen.findByText('已提交');
  expect(writes).toHaveLength(1);
  expect(writes[0].domain_ids).toEqual(['west']);
  expect(writes[0].records.map(r=>r.name)).toEqual(rows.slice(0,50).map(r=>r.name));
  expect(writes[0].records[0].value).toBe(rows[0].value);
});

it('粘贴新内容后从第一页展示，分页不改变提交数量',()=>{
  mount();
  fireEvent.click(screen.getByRole('checkbox',{name:/account-west/}));
  const input=screen.getByLabelText('记录内容');
  fireEvent.change(input,{target:{value:JSON.stringify(rows)}});
  fireEvent.click(screen.getByText('校验并预览'));
  fireEvent.click(screen.getByLabelText('下一页'));
  expect(screen.getByText('host-51')).toBeVisible();
  expect(screen.getByText('提交 51 项变更')).toBeEnabled();
  fireEvent.change(input,{target:{value:JSON.stringify([rows[0]])}});
  fireEvent.click(screen.getByText('校验并预览'));
  expect(screen.getByText('host-1')).toBeVisible();
  expect(screen.queryByLabelText('下一页')).toBeNull();
  expect(screen.getByText('提交 1 项变更')).toBeEnabled();
});

it('搜索结果、空列表及失败各有一个可区分账户的标题',async()=>{
  mount();
  fireEvent.click(screen.getByText('跨域名搜索'));
  for(const domain of domains)fireEvent.click(screen.getByRole('checkbox',{name:new RegExp(domain.account_id)}));
  fireEvent.click(screen.getByText('搜索已选域名'));
  await screen.findByText('域名暂时不可用');
  expect(screen.getByText('没有匹配记录')).toBeVisible();
  expect(screen.getByText('host-1')).toBeVisible();
  const headings=screen.getAllByRole('heading',{name:/same\.test/});
  expect(headings).toHaveLength(domains.length);
  for(const [index,domain] of domains.entries())expect(headings[index]).toHaveTextContent(domain.account_id);
});

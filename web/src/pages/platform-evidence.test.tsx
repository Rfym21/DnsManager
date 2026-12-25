import {cleanup,fireEvent,render,screen,within} from '@testing-library/react';
import {afterEach,describe,expect,it,vi} from 'vitest';
import PlatformEvidencePage from './platform-evidence';

const session=vi.hoisted(()=>({user:{role:'admin'},domain_id:''}));
vi.mock('../lib/context',()=>({useAuth:()=>({session})}));
afterEach(()=>{
  cleanup();
  session.user.role='admin';
  session.domain_id='';
});

describe('平台能力',()=>{
  it('limits the page to administrators outside single-domain sessions',()=>{
    session.user.role='user';
    const {rerender}=render(<PlatformEvidencePage/>);
    expect(screen.getByText(/需要管理员/)).toBeInTheDocument();
    session.user.role='admin';
    session.domain_id='restricted';
    rerender(<PlatformEvidencePage/>);
    expect(screen.queryByRole('searchbox')).not.toBeInTheDocument();
  });

  it('shows operation-specific mock evidence without claiming live access',()=>{
    render(<PlatformEvidencePage/>);
    expect(screen.getByRole('button',{name:/DNS 解析 23/})).toHaveAttribute('aria-pressed','true');
    fireEvent.change(screen.getByRole('searchbox'),{target:{value:'CloudFlare'}});
    fireEvent.click(screen.getByRole('button',{name:/Cloudflare/}));
    const row=within(screen.getByRole('row',{name:/记录列表/}));
    expect(row.getByText('TestCloudflareCRUDAndPauseRoot')).toBeInTheDocument();
    expect(row.getByText(/2026-12-25 · v2.3.3/)).toBeInTheDocument();
    expect(row.getAllByText('未验证')).toHaveLength(2);
    expect(within(screen.getByRole('row',{name:/创建域名/})).getAllByText('未验证')).toHaveLength(3);
    fireEvent.change(screen.getByRole('combobox'),{target:{value:'mock'}});
    expect(screen.queryByText('创建域名')).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox'),{target:{value:'read'}});
    expect(screen.getByText('没有匹配的操作')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button',{name:'清除筛选'}));
    expect(screen.getByRole('button',{name:/Cloudflare/})).toBeInTheDocument();
  });

  it('separates deployment targets from MCP tools and filters by action',()=>{
    render(<PlatformEvidencePage/>);
    fireEvent.click(screen.getByRole('button',{name:/证书部署 51/}));
    expect(screen.getByRole('button',{name:/SamWaf/})).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button',{name:/MCP 工具 28/}));
    fireEvent.change(screen.getByRole('searchbox'),{target:{value:'weight_update'}});
    fireEvent.click(screen.getByRole('button',{name:/record_manage/}));
    expect(screen.getByText('TestMCPWeightsValidationAndPartialFailure')).toBeInTheDocument();
    expect(screen.queryByText('weight_list')).not.toBeInTheDocument();
    expect(screen.getByText(/dns:write/)).toBeInTheDocument();
  });
});

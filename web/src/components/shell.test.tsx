import {cleanup,fireEvent,render,screen,within} from '@testing-library/react';
import {MemoryRouter,Route,Routes} from 'react-router-dom';
import {afterEach,expect,it,vi} from 'vitest';
import * as context from '../lib/context';
import type {User} from '../lib/types';
import {AppShell} from './shell';

afterEach(cleanup);

function mount(role:User['role'],domain_id?:string){
 const user={id:'fixture',username:'member',enabled:true,totp_enabled:false,role};
 vi.spyOn(context,'useAuth').mockReturnValue({session:{user,domain_id,csrf_token:''},loading:false,setSession:vi.fn()});
 render(<MemoryRouter initialEntries={['/audit']}>
  <Routes>
   <Route element={<AppShell/>}>
    <Route path="/audit" element={<div/>}/>
    <Route path="/domains/zone" element={<h1>已授权域名</h1>}/>
   </Route>
  </Routes>
 </MemoryRouter>);
}

it.each([
 ['admin',undefined,'/'],
 ['restricted',undefined,'/'],
 ['domain',undefined,'/domains'],
 ['admin','zone','/domains/zone'],
] as const)('侧栏和手机顶部的标志指向当前会话的首页 (%s, %s)',(role,domain,home)=>{
 mount(role,domain);
 const links=screen.getAllByRole('link',{name:'DNS Manager'});
 expect(links).toHaveLength(2);
 for(const link of links){
  expect(link).toHaveAttribute('href',home);
  expect(within(link).getByAltText('')).toHaveAttribute('src','/logo.svg');
 }
});

it('从手机导航点击标志后关闭菜单并返回授权域名',async()=>{
 mount('domain','zone');
 const open=screen.getByRole('button',{name:'打开导航'});
 expect(open).toHaveClass('icon-button','menu-button');
 fireEvent.click(open);
 const menu=await screen.findByRole('dialog',{name:'主导航'});
 fireEvent.click(within(menu).getByRole('link',{name:'DNS Manager'}));
 expect(await screen.findByRole('heading',{name:'已授权域名'})).toBeVisible();
 expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
});

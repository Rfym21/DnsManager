import {act,cleanup,fireEvent,render,screen} from '@testing-library/react';
import {afterEach,expect,it,vi} from 'vitest';
import {ListToolbar} from './list-toolbar';
import {Field} from './ui';

afterEach(cleanup);

it('聚焦平铺的筛选条件时保持展开，收起后聚焦搜索或操作按钮不会再展开',()=>{
  render(<ListToolbar active={[]} search={<input type="search" aria-label="搜索"/>} clear={vi.fn()}>
    <select aria-label="账户"><option>全部账户</option></select>
    <Field label="开始日期"><input type="date"/></Field>
  </ListToolbar>);
  const toggle=screen.getByRole('button',{name:'筛选'});
  expect(toggle).toHaveAttribute('aria-expanded','false');
  for(const label of ['账户','开始日期']){
    const field=screen.getByLabelText(label);
    act(()=>field.focus());
    expect(toggle).toHaveAttribute('aria-expanded','true');
    expect(field).toHaveFocus();
    act(()=>toggle.focus());
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded','false');
  }
  act(()=>screen.getByRole('searchbox').focus());
  expect(toggle).toHaveAttribute('aria-expanded','false');
  act(()=>screen.getByRole('button',{name:'清除筛选'}).focus());
  expect(toggle).toHaveAttribute('aria-expanded','false');
});

import {expect,it} from 'vitest';
import {utils,write} from 'xlsx';
import {billHeaders,readBillFile} from './asset-bills';

const values=['example.test','样例','2023-12-31','2024-12-30','2024-02-29','CNY','20.00','20.00','0.02','','3'];
function file(name:string,buffer:ArrayBuffer):File{
  return {name,size:buffer.byteLength,arrayBuffer:async()=>buffer} as File;
}
function csv(lines:string[]){return file('test.csv',new TextEncoder().encode(lines.join('\n')).buffer);}

it('UTF-8 CSV 保留日期和十进制文本，拒绝截断导入',async()=>{
  const records=await readBillFile(csv([billHeaders,values.join(',')]));
  expect(records[0]).toMatchObject({registrar:'样例',due_date:'2024-02-29',paid:'20.00',refund:'0.02',version:3});
  await expect(readBillFile(csv([billHeaders,...Array(501).fill(values.join(','))]))).rejects.toThrow(/500/);
});

it('只读 XLSX 第一张表，忽略汇总、净支出和提醒状态，拒绝公式',async()=>{
  const book=utils.book_new();
  const sheet=utils.aoa_to_sheet([[...billHeaders.split(','),'net','reminded'],[...values,'19.98',true]]);
  utils.book_append_sheet(book,sheet,'账单');
  utils.book_append_sheet(book,utils.aoa_to_sheet([['CNY','19.98']]),'按币种汇总');
  const load=()=>readBillFile(file('test.xlsx',write(book,{type:'array',bookType:'xlsx'})));
  const rows=await load();
  expect(rows).toHaveLength(1);expect(rows[0]).not.toHaveProperty('net');expect(rows[0]).not.toHaveProperty('reminded');
  sheet.G2={t:'n',v:20,f:'10+10'};
  await expect(load()).rejects.toThrow(/公式/);
});

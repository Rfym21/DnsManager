import type {RequestBody,Success} from '../generated/contracts';

export type AssetProfile = RequestBody<'put_api_v1_assets'>;
export type AssetItem = Success<'get_api_v1_assets'>['items'][number];
export type BillInput = RequestBody<'post_api_v1_assets_bills'>['items'][number];
export type Report = Success<'get_api_v1_assets_bills'>;
export type BillItem = Report['items'][number];
export type Preview = Success<'post_api_v1_assets_bills'>;

const columns = ['name','registrar','period_start','period_end','due_date','currency','due','paid','refund'] as const;
export const billHeaders = [...columns,'remind_on','version'].join(',');

// Read the first worksheet only. An exported summary must never be re-imported
// as invoices. Never calculate, evaluate formulas or round money in the browser.
export async function readBillFile(file:File):Promise<BillInput[]> {
  if (file.size>2*1024*1024) throw new Error('文件不能超过 2 MB');
  if (!/\.(xlsx|csv)$/i.test(file.name)) throw new Error('请选择 XLSX 或 CSV 文件');
  const xlsx=await import('xlsx');
  const book=xlsx.read(await file.arrayBuffer(), {type:'array',raw:true,codepage:65001,sheetRows:502,sheets:0});
  const sheet=book.Sheets[book.SheetNames[0]];
  if (!sheet?.['!ref']) throw new Error('工作表没有数据');
  const range=xlsx.utils.decode_range(sheet['!fullref']??sheet['!ref']);
  if (range.e.r>500 || range.e.c>31) throw new Error('每次最多 500 条账单、32 列，请拆分后导入');
  for (const [key,value] of Object.entries(sheet)) {
    if (!key.startsWith('!') && value.f) throw new Error('请将公式转成文本值，再导入');
  }
  const [header,...rows]=xlsx.utils.sheet_to_json<unknown[]>(sheet,{header:1,blankrows:false,defval:'',raw:true});
  if (!header || !rows.length) throw new Error('表格需要标题和至少一条账单');
  const keys=header.map(v=>String(v).trim().toLowerCase());
  if (new Set(keys).size!==keys.length || !columns.every(c=>keys.includes(c))) throw new Error('标题重复或缺少列，请核对表头');
  return rows.map((row,i)=>{
    const get=(key:string)=>String(row[keys.indexOf(key)]??'').trim();
    const rawVersion=get('version')||'0';
    const version=Number(rawVersion);
    if (!/^[0-9]+$/.test(rawVersion) || !Number.isSafeInteger(version)) throw new Error('第 '+(i+1)+' 条账单的版本无效');
    return {name:get('name'),registrar:get('registrar'),period_start:get('period_start'),period_end:get('period_end'),
      due_date:get('due_date'),currency:get('currency'),due:get('due'),paid:get('paid'),refund:get('refund'),
      remind_on:get('remind_on'),version};
  });
}

export function downloadBillFile(data:Success<'get_api_v1_assets_bills_export'>) {
  const bytes=Uint8Array.from(atob(data.content),c=>c.charCodeAt(0));
  const link=document.createElement('a');
  const url=URL.createObjectURL(new Blob([bytes],{type:data.content_type}));
  link.href=url;link.download=data.filename;link.click();
  const release=URL.revokeObjectURL.bind(URL);
  setTimeout(()=>release(url),1000);
}

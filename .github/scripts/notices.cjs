// Reproduce the source and release notices from installed, pinned packages. No network requests.
const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

const root = path.resolve(__dirname, '../..');
const go = (...args) => JSON.parse(execFileSync('go', args, {cwd:path.join(root,'server'), encoding:'utf8'}));
const {GOMODCACHE,GOROOT} = go('env','-json','GOMODCACHE','GOROOT');
const manifest = go('mod','edit','-json');
if (manifest.Replace?.length) throw new Error('Review replacement module licenses before regenerating the index');
const packages = require('../../web/package-lock.json').packages;
const output = path.join(root,'THIRD-PARTY-LICENSES.md');
const texts = new Map();

function include(file,label) {
  const text = fs.readFileSync(file,'utf8').replace(/\r\n/g,'\n').replace(/[ \t]+$/gm,'').trimEnd();
  if (!text || text.includes('\uFFFD')) throw new Error('Missing or invalid notice '+file);
  if (!texts.has(text)) texts.set(text,texts.size+1);
  return '['+label+'](#text-'+texts.get(text)+')';
}

function files(dir) {
  return fs.readdirSync(dir,{recursive:true,withFileTypes:true})
    .filter(f=>f.isFile() && /^(?:licen[cs]e(?:-[a-z0-9-]+)?|copying|notice|copyright(?:notice)?)(?:\.(txt|md))?$/i.test(f.name))
    .map(f=>path.relative(dir,path.join(f.parentPath,f.name)).split(path.sep).join('/'))
    .filter(f=>!/(^|\/)(?:node_modules|testdata)\//.test(f)).sort()
    .map(f=>include(path.join(dir,f),f));
}

const lines = [
  '# 第三方许可与声明', '',
  '此清单与同目录的 [NOTICE](NOTICE) 一并提供。上游彩虹 DNS 的署名和 MIT 全文见 NOTICE。各项声明仅适用于其覆盖的材料。', '',
  '公开分发待定。请特别核实 xlsReader 的 GPL v3 条款、MySQL 驱动的 MPL 2.0 条款及对应源码提供安排。保留许可文本不能单独完成这些义务。', '',
  '按 server/go.mod、web/package-lock.json 和本地安装包生成。包含 Go 标准库、直接及间接模块、前端非开发依赖和生成样式的 Tailwind CSS。清单可能包含未链接或未打入最终前端的组件。镜像基础系统与系统软件包另行核查。', '',
  '由 node .github/scripts/notices.cjs --write 生成。内容相同的文本共用编号。', '',
  '## Go', '', '| 模块 | 版本 | 随附文本 |','|---|---|---|',
  '| Go 标准库 | 以构建所用工具链为准 | '+include(path.join(GOROOT,'LICENSE'),'LICENSE')+' |',
];

for (const {Path,Version} of manifest.Require.sort((a,b)=>a.Path<b.Path?-1:a.Path>b.Path?1:0)) {
  const escaped = (Path+'@'+Version).replace(/[A-Z]/g,c=>'!'+c.toLowerCase());
  const notices = files(path.join(GOMODCACHE,escaped));
  if (!notices.length) throw new Error('Review license for '+Path);
  lines.push('| '+Path+' | '+Version+' | '+notices.join(' · ')+' |');
}
lines.push('', '## npm', '',
  'react-remove-scroll-bar 2.3.8 的包内 README 声明 MIT，缺少全文。附[同一项目后续发布补入的文本](https://github.com/theKashey/react-remove-scroll-bar/blob/40feef13e0eb9df430e0e425c5664de93dc2750b/LICENSE)供核对，仍需确认适用版本。victory-vendor 37.3.6 额外保留[对应标签的根许可](https://github.com/FormidableLabs/victory/blob/v37.3.6/LICENSE.txt)和随包各子库许可。', '',
  '| 包 | 版本 | 包声明 | 随附文本 |','|---|---|---|---|');
for (const key of Object.keys(packages).sort()) {
  const entry=packages[key];
  if (!key || (entry.dev && key!=='node_modules/tailwindcss')) continue;
  const dir=path.join(root,'web',key);
  const pkg=JSON.parse(fs.readFileSync(path.join(dir,'package.json'),'utf8'));
  if (pkg.version!==entry.version) throw new Error('Run npm ci in web/ to install '+key+'@'+entry.version);
  const notices=files(dir);
  if (pkg.name==='react-remove-scroll-bar' && pkg.version==='2.3.8' || pkg.name==='victory-vendor' && pkg.version==='37.3.6') {
    notices.unshift(include(path.join(root,'docs/licenses',pkg.name+'.txt'),'项目仓库许可'));
  }
  if (!notices.length) throw new Error('Review license for '+key);
  lines.push('| '+pkg.name+' | '+entry.version+' | '+(entry.license||pkg.license||'待核对')+' | '+notices.join(' · ')+' |');
}
for (const [text,id] of texts) lines.push('', '## Text '+id, '', '~~~~text',text,'~~~~');
const generated=lines.join('\n')+'\n';
if(process.argv[2]==='--write') fs.writeFileSync(output,generated);
else if(process.argv[2]==='--check') {
  if(fs.readFileSync(output,'utf8')!==generated) throw new Error('Stale third-party notices. Run node .github/scripts/notices.cjs --write');
} else throw new Error('Use --write or --check');
console.log('Verified '+texts.size+' distinct notices.');

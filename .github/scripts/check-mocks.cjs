// Run only the offline tests cited by the generated catalog. A skipped test is not evidence.
const {spawnSync}=require('node:child_process');
const path=require('node:path');
const {platforms}=require('../../web/src/generated/platform-evidence.json');
const required=new Map();
for(const p of platforms) for(const op of p.operations) {
  if(!op.mock) continue;
  const [file,name]=op.mock.source.split('#');
  const dir=path.posix.dirname(file).slice('server/'.length);
  if(!/^internal\/[\w/]+$/.test(dir) || !/^Test\w+$/.test(name)) throw new Error('Invalid mock reference '+op.mock.source);
  required.set(dir+'#'+name,{dir,name});
}
if(!required.size) throw new Error('Missing mock evidence');
const entries=[...required.values()];
const packages=[...new Set(entries.map(e=>'./'+e.dir))];
const pattern='^('+entries.map(e=>e.name).join('|')+')$';
const env=Object.fromEntries(Object.entries(process.env).filter(([key])=>!/DSN/i.test(key)));
const result=spawnSync('go',['test','-json','-race','-p','1','-count=1','-run',pattern,...packages],{
  cwd:path.resolve(__dirname,'../../server'),env,encoding:'utf8',maxBuffer:16*1024*1024,
});
if(result.error) throw result.error;
if(result.stderr) process.stderr.write(result.stderr);
const incomplete=[];
for(const line of result.stdout.trim().split('\n')) {
  if(!line) continue;
  const {Action,Package,Test,Output}=JSON.parse(line);
  if(Action==='build-output' && Output) process.stderr.write(Output);
  if(!Test || !Package) continue;
  const key=Package.slice(Package.indexOf('/internal/')+1)+'#'+Test;
  if(Action==='skip' || Action==='fail') incomplete.push(key);
  if(Action==='pass') required.delete(key);
}
if(result.status!==0 || required.size || incomplete.length) {
  const names=new Set([...incomplete,...required.keys()]);
  throw new Error('Mock evidence failed, skipped or missing: '+[...names].join(', '));
}
console.log('Passed '+entries.length+' distinct offline tests cited in platform evidence.');

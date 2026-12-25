const {test} = require('node:test');
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const root = path.resolve(__dirname,'../..');
const read = file => fs.readFileSync(path.join(root,file),'utf8');
const required = ['NOTICE','THIRD-PARTY-LICENSES.md'];

// The original MIT file was verified at the two upstream commits in NOTICE.
test('source retains upstream copyright and separate project licensing status',()=>{
  const notice=read('NOTICE');
  assert.match(notice,/公开分发待定/);
  assert.ok(notice.includes(read('UPSTREAM_COMMIT').trim()));
  assert.equal(createHash('sha256').update(notice.slice(notice.indexOf('MIT License\n'))).digest('hex'),
    'd193ecfff87efa924367756763f391598bb83edeee3822ea12f0af4d8b8629bc');
  for(const file of required) assert.ok(read('README.md').includes(']('+file+')'));
  assert.match(read('THIRD-PARTY-LICENSES.md'),/GNU GENERAL PUBLIC LICENSE/);
  assert.match(read('THIRD-PARTY-LICENSES.md'),/Mozilla Public License Version 2\.0/);
});

test('all six offline release packages retain byte-identical notices at top level',t=>{
  const cwd=fs.mkdtempSync(path.join(os.tmpdir(),'dnsmgr-release-'));
  t.after(()=>fs.rmSync(cwd,{recursive:true,force:true}));
  fs.mkdirSync(path.join(cwd,'dist'));
  const script=path.join(__dirname,'package.sh');
  for(const system of ['linux','darwin','windows']) for(const arch of ['amd64','arm64']) {
    const pkg='dnsmgr_test_'+system+'_'+arch;
    const windows=system==='windows';
    fs.mkdirSync(path.join(cwd,'build',pkg),{recursive:true});
    fs.writeFileSync(path.join(cwd,'build',pkg,windows?'dnsmgr.exe':'dnsmgr'),'offline test binary');
    execFileSync('bash',[script,pkg,system],{cwd});
    for(const file of required){
      const content=windows?execFileSync('unzip',['-p','dist/'+pkg+'.zip',pkg+'/'+file],{cwd}):
        execFileSync('tar',['-xOzf','dist/'+pkg+'.tar.gz',pkg+'/'+file],{cwd});
      assert.equal(content.toString(),read(file));
    }
  }
});

test('both runtime image recipes use the release notice files',()=>{
  for(const recipe of ['Dockerfile','.github/docker/Dockerfile']) {
    const runtime=read(recipe).split('\nFROM ').at(-1);
    for(const file of required){
      const source=recipe==='Dockerfile'?file:'$'+'{TARGETARCH}/'+file;
      assert.ok(runtime.includes('COPY '+source+' /usr/share/doc/dnsmgr/'),recipe+' missing '+file);
      assert.ok(runtime.includes('test -s /usr/share/doc/dnsmgr/'+file),recipe+' missing build check for '+file);
    }
  }
});

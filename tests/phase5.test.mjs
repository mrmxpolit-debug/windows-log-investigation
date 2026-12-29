import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import {createHash, randomBytes} from 'node:crypto';
import {mkdtempSync,readFileSync,writeFileSync,appendFileSync,rmSync,readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spreadsheetCell} from '../server/csvSafety.ts';
import {boundedRule} from '../server/ruleSafety.ts';
import {loadDetectionRules} from '../server/detectionEngine.ts';

const token=()=>randomBytes(32).toString('hex'),sum=x=>createHash('sha256').update(x).digest('hex');
const analyst=token(),reviewer=token(),monitor=token();
const rootFor=t=>{const root=mkdtempSync(join(tmpdir(),'wli5-')); t.after(()=>rmSync(root,{recursive:true,force:true,maxRetries:4}));return root;};
const registry=(root,records)=>{const file=join(root,'actors.json');writeFileSync(file,JSON.stringify(records),{mode:0o600});return file;};
const actors=[{id:'alice',role:'analyst',tokenSha256:sum(analyst)},{id:'bob',role:'reviewer',tokenSha256:sum(reviewer)},{id:'monitor1',role:'monitor',tokenSha256:sum(monitor)}];
function launch(root,config){
  return spawn(process.execPath,['--import','tsx','server.ts','--production'],{env:{...process.env,
    HOST:'127.0.0.1',PORT:'0',WLI_DATA_DIR:root,WLI_KEY_FILE:'',WLI_TOKEN:'',WLI_REVIEWER_TOKEN:'',WLI_MONITOR_TOKEN:'',
    WLI_ACTORS_FILE:config},stdio:['ignore','pipe','inherit']});
}
async function start(t,root,config){
  const child=launch(root,config);
  async function stop(){if(child.exitCode!==null||child.signalCode)return;const done=once(child,'exit');child.kill();await done;}
  t.after(stop);
  for await(const line of createInterface({input:child.stdout})){
    const url=line.match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
    if(url)return {stop,request:(path,key=analyst,options={})=>fetch(url+'/api/'+path,{...options,headers:{...(key?{Authorization:'Bearer '+key}:{}),...options.headers}})};
  }
  throw Error('Startup failed');
}
test('named actor roles, audit chain, legacy migration, persistence and corruption fail closed',async t=>{
  const root=rootFor(t),config=registry(root,actors);
  const legacy='{"role":"analyst","action":"legacy historical entry"}\n';
  writeFileSync(join(root,'audit.jsonl'),legacy,{mode:0o600});
  let server=await start(t,root,config);
  assert.equal((await server.request('session',null)).status,401);
  assert.equal((await (await server.request('session')).json()).actorId,'alice');
  assert.equal((await (await server.request('session',reviewer)).json()).role,'reviewer');
  assert.equal((await server.request('cases',monitor)).status,403);
  const sample=readFileSync('tests/fixtures/phase33.jsonl');
  const response=await server.request('cases?name=sample.jsonl',analyst,{method:'POST',headers:{'Content-Type':'application/x-ndjson'},body:sample});
  assert.equal(response.status,201);const item=await response.json(),p='cases/'+item.id+'/';
  assert.equal((await server.request(p+'verify',reviewer)).status,200);
  const note=await server.request(p+'workspace',analyst,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({revision:0,kind:'note',text:'Synthetic review'})});
  assert.equal(note.status,201);assert.equal((await note.json()).entries[0].actor,'alice');
  const check=await (await server.request('audit',monitor)).json();
  assert.equal(check.verified,true);assert.equal(check.entries,3);assert.equal(check.legacyPrefixBytes,Buffer.byteLength(legacy));
  const journal=readFileSync(join(root,'audit.v2.jsonl'),'utf8');
  assert.match(journal,/"actor":"alice"/);assert.match(journal,/"actor":"bob"/);
  assert.ok(!journal.includes(analyst)&&!journal.includes(reviewer)&&!journal.includes('Synthetic review'));
  await server.stop();
  server=await start(t,root,config);
  assert.deepEqual(await (await server.request('audit',monitor)).json(),check);
  appendFileSync(join(root,'audit.v2.jsonl'),'\n');
  assert.equal((await server.request('audit',monitor)).status,409);
  assert.equal((await server.request(p+'verify',reviewer)).status,503);
  await server.stop();
  const child=launch(root,config);const [code]=await once(child,'exit');assert.equal(code,1);
});
test('duplicate identities reject startup and malformed token cannot authenticate',async t=>{
  const root=rootFor(t);
  let config=registry(root,[actors[0],{...actors[1],tokenSha256:actors[0].tokenSha256}]);
  const child=launch(root,config);const [code]=await once(child,'exit');assert.equal(code,1);
  config=registry(root,[actors[0],{id:'empty-token',role:'reviewer',tokenSha256:sum('')}]);
  const server=await start(t,root,config);
  assert.equal((await server.request('cases',null)).status,401);
});
test('CSV safety protects formula prefixes without changing normal values',()=>{
  for(const v of ['=1+1',' +1','-1','@SUM(1,2)','\tplain','\rplain','\nplain','\ufeff=1'])assert.equal(spreadsheetCell(v),"'"+v);
  assert.equal(spreadsheetCell('host-01'),'host-01');
});
test('rule loading rejects oversized, cyclic and deeply nested declarative input',t=>{
  const root=rootFor(t);
  writeFileSync(join(root,'big.yaml'),'x'.repeat(1024*1024+1));
  writeFileSync(join(root,'cycle.yaml'),'self: &cycle {self: *cycle}');
  assert.deepEqual(loadDetectionRules(root),[]);
  const cycle={};cycle.self=cycle;assert.throws(()=>boundedRule(cycle),/Cyclic/);
  let deep={};for(let i=0;i<65;i++)deep={child:deep};
  assert.throws(()=>boundedRule(deep),/limit/);
});

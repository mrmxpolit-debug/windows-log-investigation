import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { randomBytes,createHash } from 'node:crypto';
import { mkdtempSync,readFileSync,appendFileSync,rmSync,readdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { once } from 'node:events';

const token = ()=>randomBytes(32).toString('hex');
const sum = body=>createHash('sha256').update(body).digest('hex');
const analyst=token(),reviewer=token(),monitor=token();
const sample=readFileSync('tests/fixtures/phase33.jsonl');

function start(dir,key=analyst) {
  return spawn(process.execPath,['--import','tsx','server.ts','--production'],{
    env:{...process.env,PORT:'0',HOST:'127.0.0.1',WLI_KEY_FILE:'',WLI_TOKEN:key,WLI_REVIEWER_TOKEN:reviewer,
         WLI_MONITOR_TOKEN:monitor,WLI_DATA_DIR:dir},
    stdio:['ignore','pipe','inherit']
  });
}
async function serve(t,dir){
  const child=start(dir);
  async function stop() {
    if (child.exitCode!==null || child.signalCode) return;
    const done=once(child,'exit');
    child.kill(); await done;
  }
  t.after(stop);
  for await (const line of createInterface({input:child.stdout})) {
    const url=line.match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
    if(url) {
      const request=(route,key=analyst,options={})=>fetch(url+'/api/'+route,{
        ...options,headers:{...(key?{Authorization:'Bearer '+key}:{}),...options.headers}});
      const upload=(body,extra={})=>request('cases?name=records.jsonl',analyst,{
        method:'POST',headers:{'Content-Type':'application/x-ndjson',...extra},body});
      return {stop,request,upload};
    }
  }
  throw Error('Startup failed');
}
function temporary(t) {
  const dir=mkdtempSync(join(tmpdir(),'wli-35-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true,maxRetries:4}));
  return dir;
}
test('production requires a configured analyst token',async t=>{
  const child=start(temporary(t),'');
  const [code]=await once(child,'exit');
  assert.equal(code,1);
});
test('role boundaries, monitoring, response headers and throttling',async t=>{
  const {request}=await serve(t,temporary(t));
  assert.equal((await request('live',null)).status,200);
  const denied=await request('cases',null);
  assert.equal(denied.status,401);
  assert.equal(denied.headers.get('cache-control'),'no-store');
  assert.equal(denied.headers.get('x-frame-options'),'DENY');
  assert.ok(denied.headers.has('content-security-policy'));
  assert.equal((await request('metrics',monitor)).status,200);
  assert.equal((await request('storage',monitor)).status,200);
  assert.equal((await request('cases',monitor)).status,403);
  assert.equal((await request('cases',reviewer,{method:'POST'})).status,403);
  assert.equal((await request('cases',reviewer)).status,200);
  for(let i=0;i<19;i++) assert.equal((await request('health',null)).status,401);
  assert.equal((await request('health',null)).status,429);
  assert.equal((await request('health')).status,200);
});
test('invalid digest and invalid input leave no published case',async t=>{
  const root=temporary(t);
  const {upload,request}=await serve(t,root);
  assert.equal((await upload(sample,{'X-Evidence-SHA256':'0'.repeat(64)})).status,409);
  assert.equal((await upload(sample,{'X-Evidence-SHA256':'invalid'})).status,400);
  assert.equal((await upload('null\nbroken')).status,422);
  assert.deepEqual((await (await request('cases')).json()).cases,[]);
  assert.ok(!readdirSync(root).some(x=>x.startsWith('.pending')));
  assert.equal((await (await request('metrics')).json()).integrityFailures,1);
});
test('raw XML case persists over restart and verifies both files',async t=>{
  const root=temporary(t);
  const server=await serve(t,root);
  const xml=readFileSync('tests/fixtures/phase1/synthetic-authentication.xml');
  const response=await server.upload(xml,{'Content-Type':'application/xml','X-Evidence-SHA256':sum(xml)});
  assert.equal(response.status,201);
  const record=await response.json();
  await server.stop();
  const {request}=await serve(t,root);
  assert.deepEqual((await (await request('cases')).json()).cases,[record]);
  const path='cases/'+record.id+'/';
  assert.equal((await request(path+'verify',reviewer)).status,200);
  assert.equal(sum(Buffer.from(await (await request(path+'input')).arrayBuffer())),sum(xml));
  appendFileSync(join(root,record.id,'input'),'x');
  assert.equal((await request(path+'results')).status,409);
  assert.equal((await request(path+'verify')).status,409);
});
test('large mixed JSONL crosses old 10 MiB ceiling, detects result and manifest changes',async t=>{
  const root=temporary(t);
  const {upload,request}=await serve(t,root);
  const row=sample.toString().split('\n')[0];
  const data=Buffer.concat([sample,Buffer.from('null\ninvalid\n'+(row+'\n').repeat(17000))]);
  assert.ok(data.length>10*1024*1024);
  const response=await upload(data,{'X-Evidence-SHA256':sum(data)});
  assert.equal(response.status,201);
  const record=await response.json();
  assert.equal(record.events_valid,17007);
  assert.equal(record.events_malformed,2);
  assert.equal(record.findings,3);
  assert.equal(record.links,4);
  assert.equal(record.sha256,sum(data));
  const path='cases/'+record.id+'/';
  const results=await (await request(path+'results')).text();
  assert.equal(sum(results),record.results_sha256);
  assert.equal(results.trim().split('\n').length,record.findings+record.links+record.correlations);
  appendFileSync(join(root,record.id,'results'),'x');
  assert.equal((await request(path+'results')).status,409);
  appendFileSync(join(root,record.id,'manifest'),'x');
  assert.ok((await (await request('cases')).json()).cases[0].error);
  assert.equal((await request(path+'verify')).status,409);
  const log=readFileSync(join(root,'audit.jsonl'),'utf8');
  assert.ok(log.includes('read_failed') && !log.includes(analyst) && !log.includes(row));
});

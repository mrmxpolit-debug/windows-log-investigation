import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {createHash,randomBytes} from 'node:crypto';
import {mkdtempSync,readFileSync,appendFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {once} from 'node:events';
const sum=x=>createHash('sha256').update(x).digest('hex');
const analyst=randomBytes(32).toString('hex'),reviewer=randomBytes(32).toString('hex'),monitor=randomBytes(32).toString('hex');
const sample=readFileSync('tests/fixtures/phase33.jsonl');
async function start(root,t){
  const child=spawn(process.execPath,['--import','tsx','server.ts','--production'],{env:{...process.env,
    HOST:'127.0.0.1',PORT:'0',WLI_DATA_DIR:root,WLI_KEY_FILE:'',WLI_TOKEN:analyst,
    WLI_REVIEWER_TOKEN:reviewer,WLI_MONITOR_TOKEN:monitor},stdio:['ignore','pipe','inherit']});
  async function stop(){if(child.exitCode!==null||child.signalCode)return;const done=once(child,'exit');child.kill();await done;}
  t.after(stop);
  for await(const line of createInterface({input:child.stdout})){
    const base=line.match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
    if(base)return {stop,request:(path,key=analyst,options={})=>fetch(base+'/api/'+path,{...options,headers:{...(key?{Authorization:'Bearer '+key}:{}),...options.headers}})};
  }
  throw Error('Server failed');
}
test('case workspace, custody, reporting, role boundaries, integrity and restart',async t=>{
  const root=mkdtempSync(join(tmpdir(),'wli4-'));
  t.after(()=>rmSync(root,{recursive:true,force:true,maxRetries:4}));
  const server=await start(root,t);
  const input=Buffer.concat([sample,Buffer.from('invalid\n')]);
  const response=await server.request('cases?name=sample.jsonl',analyst,{method:'POST',headers:{'Content-Type':'application/x-ndjson'},body:input});
  assert.equal(response.status,201);
  const record=await response.json(),p='cases/'+record.id+'/';
  const write=(revision,kind,text,key=analyst)=>server.request(p+'workspace',key,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({revision,kind,text})});
  assert.equal((await server.request(p+'workspace',null)).status,401);
  assert.equal((await server.request(p+'workspace',monitor)).status,403);
  assert.equal((await (await server.request(p+'workspace',reviewer)).json()).revision,0);
  assert.equal((await write(0,'note','Reviewer cannot modify',reviewer)).status,403);
  assert.equal((await write(0,'status','unknown')).status,400);
  assert.equal((await write(0,'note','')).status,400);
  assert.equal((await write(0,'note','Synthetic analysis note')).status,201);
  assert.equal((await write(0,'note','Stale revision')).status,409);
  assert.equal((await write(1,'custody','Received synthetic file')).status,201);
  assert.equal((await write(2,'status','review')).status,201);
  const filtered=await (await server.request(p+'timeline?eventId=4625&limit=2',reviewer)).json();
  assert.equal(filtered.total,3);assert.equal(filtered.items.length,2);assert.equal(filtered.next,2);
  assert.equal(filtered.items[0].recordId,'0');
  assert.equal((await server.request(p+'timeline?limit=0')).status,400);
  assert.equal((await server.request(p+'timeline?from=bad')).status,400);
  assert.equal((await server.request(p+'timeline',monitor)).status,403);
  const findings=await (await server.request(p+'findings?limit=2',reviewer)).json();
  assert.equal(findings.total,3);assert.equal(findings.items.length,2);assert.ok(findings.items[0].references.length);
  const finding=findings.items[0];
  const disposition=(findingId,key=analyst)=>server.request(p+'workspace',key,{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({revision:3,kind:'disposition',findingId,disposition:'false_positive',text:'Synthetic authorized change'})});
  assert.equal((await disposition(finding.id,reviewer)).status,403);
  assert.equal((await disposition('invalid-id')).status,404);
  assert.equal((await disposition(finding.id)).status,201);
  const reviewed=await (await server.request(p+'findings',reviewer)).json();
  assert.equal(reviewed.items.find(f=>f.id===finding.id).review.disposition,'false_positive');
  const workspace=await (await server.request(p+'workspace',reviewer)).json();
  assert.equal(workspace.status,'review');assert.equal(workspace.entries.length,4);
  const report=await server.request(p+'report',reviewer);
  assert.equal(report.status,200);
  const body=await report.text(),data=JSON.parse(body);
  assert.equal(report.headers.get('x-report-sha256'),sum(body));
  assert.equal(data.statistics.read,8);assert.equal(data.statistics.valid,7);assert.equal(data.statistics.rejected,1);
  assert.equal(data.statistics.channels.reduce((a,[,n])=>a+n,0),7);
  assert.equal(data.evidence.sha256,sum(input));assert.deepEqual(data.workspace,workspace);
  assert.equal(data.findingPreview.length,3);assert.ok(data.statistics.timelinePreview.earliest.length);
  assert.equal(await (await server.request(p+'report')).text(),body);
  const text=await server.request(p+'report?format=text',reviewer);
  assert.equal(text.status,200);assert.match(await text.text(),/^WLI & DFP FORENSIC REPORT/);
  assert.equal((await server.request(p+'report',monitor)).status,403);
  assert.equal(sum(readFileSync(join(root,record.id,'input'))),record.sha256);
  await server.stop();
  const resumed=await start(root,t);
  assert.deepEqual(await (await resumed.request(p+'workspace')).json(),workspace);
  assert.equal((await resumed.request(p+'verify')).status,200);
  appendFileSync(join(root,record.id,'workspace'),'x');
  assert.equal((await resumed.request(p+'workspace')).status,409);
  assert.equal((await resumed.request(p+'report')).status,409);
  assert.equal((await resumed.request(p+'verify')).status,200);
});
test('forensic report fails closed when input or result data no longer matches',async t=>{
  const root=mkdtempSync(join(tmpdir(),'wli4-'));
  t.after(()=>rmSync(root,{recursive:true,force:true,maxRetries:4}));
  const {request}=await start(root,t);
  const xml=readFileSync('tests/fixtures/phase1/synthetic-authentication.xml');
  const response=await request('cases?name=synthetic.xml',analyst,{method:'POST',headers:{'Content-Type':'application/xml'},body:xml});
  assert.equal(response.status,201);
  const record=await response.json(),p='cases/'+record.id+'/';
  const report=await request(p+'report');
  assert.equal(report.status,200);
  assert.equal((await report.json()).statistics.valid,record.events_valid);
  appendFileSync(join(root,record.id,'results'),'x');
  assert.equal((await request(p+'report')).status,409);
  assert.equal((await request(p+'timeline')).status,409);
  assert.equal((await request(p+'findings')).status,409);
});

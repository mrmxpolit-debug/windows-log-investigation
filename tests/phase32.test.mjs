import {randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import test from 'node:test';
import { loadDetectionRules, runDetectionEngine } from '../server/detectionEngine.ts';
import { loadCorrelationRules, runCorrelationPipeline } from '../server/correlationEngine.ts';

const read = name => JSON.parse(readFileSync(new URL(name, import.meta.url), 'utf8'));
const base = read('./expected/phase1/synthetic-process-creation.json');
const rules = loadDetectionRules();
const chains = loadCorrelationRules();
const detect = events => runDetectionEngine(events, rules).findings;

function records(specs) {
  const events = [];
  for (const [i, spec] of specs.entries()) {
    if (spec === 'repeat') {
      events.push({...events.at(-1)});
      continue;
    }
    const [event_id, minute = i, computer = 'A', user_name = 'alice'] = spec.split(':');
    const timestamp = new Date(Date.UTC(2026, 0, 1, 0, Number(minute))).toISOString();
    events.push({...base, event_id, record_id: String(i), computer, host: computer.toLowerCase(),
      user_name, user_sid: null, timestamp, timestamp_utc: timestamp, process_id: null,
      event_data: {TargetUserName: user_name, NewProcessName: String.raw`C:\Windows\wmic.exe`}});
  }
  return events;
}

for (const [name, specs, expected, triggered] of read('./fixtures/phase32.json')) {
  test(name, () => {
    const findings = detect(records(specs));
    assert.deepEqual(findings.map(f => f.rule_id.slice(-4)).sort(), expected);
    const result = runCorrelationPipeline([...findings, ...findings], chains);
    assert.deepEqual(result.flatMap(c => c.triggered_by_rule_id ?
      [c.triggered_by_rule_id.slice(-4)] : []).sort(), triggered);
    for (const c of result) {
      assert.equal(new Set(c.members.map(m => m.finding.id)).size, c.members.length);
    }
  });
}

test('distinct sources and actual entity keys', () => {
  const events = records(['4720','4720:1:A:bob']);
  assert.equal(detect([events[0], {...events[0], source_sha256: 'b'.repeat(64)}]).length, 2);
  const strategies = () => runCorrelationPipeline(detect(events), chains).map(c => c.strategy);
  assert.deepEqual(strategies().sort(), ['shared_host','time_window']);
  for (const e of events) {
    e.process_id = '23';
    e.event_data.SubjectLogonId = '0xab';
  }
  assert.ok(strategies().includes('process') && strategies().includes('logon_session'));
});

test('production HTTP, dashboard routes, mixed evidence and exports', {timeout: 20000}, async t => {
  const token = randomBytes(32).toString('hex');
  const root = mkdtempSync(join(tmpdir(),'wli-test-'));
  const auth = {Authorization:'Bearer '+token};
  const child = spawn(process.execPath, ['--import','tsx','server.ts'], {
    env: {...process.env,WLI_DATA_DIR:root,WLI_KEY_FILE:'',WLI_TOKEN:token,WLI_REVIEWER_TOKEN:'',WLI_MONITOR_TOKEN:'',NODE_ENV:'production', HOST:'127.0.0.1', PORT:'0'},
    stdio: ['ignore','pipe','inherit'],
  });
  t.after(async () => {
    if (child.exitCode===null && !child.signalCode) {
      const stopped = new Promise(resolve=>child.once('exit',resolve));
      child.kill(); await stopped;
    }
    rmSync(root,{recursive:true,force:true});
  });
  const lines = createInterface({input:child.stdout});
  let url;
  for await (const line of lines) {
    url = line.match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
    if (url) break;
  }
  assert.ok(url, 'production server failed to listen');
  const post = (path, body) => fetch(url + '/api/' + path, {
    method:'POST', headers:{...auth,'Content-Type':'application/json'}, body:JSON.stringify(body),
  });
  for (const path of ['/','/cases/1']) {
    assert.match(await (await fetch(url + path)).text(), /id="root"/);
  }
  const health = await (await fetch(url + '/api/health',{headers:auth})).json();
  assert.equal(health.detection_rules, 12);
  assert.equal(health.correlation_rules, 3);
  const malformed = await post('investigate/xml', {xml:'<Event><System></Event>'});
  assert.equal(malformed.status, 400);
  const [ev] = records(['4720']);
  const invalid = [null, [], 12, {...ev, source_sha256:'bad'}, {...ev, source_file:' '},
    {...ev, timestamp_utc:'invalid'}, {...ev, event_data:[]}, {...ev,source_sha256:undefined}];
  assert.equal(detect(invalid).length, 0);
  const jsonl = [ev, ...invalid, ev].map(e => JSON.stringify(e)).join('\n') + '\nbroken';
  const p = await (await post('investigate/jsonl', {jsonl})).json();
  assert.equal(p.summary.events_malformed, invalid.length + 1);
  assert.equal(p.summary.events_read, invalid.length + 3);
  assert.equal(p.events.length, 2);
  assert.equal(p.timeline.length, 2);
  assert.equal(p.findings.length, 1);
  assert.equal(p.correlations.length, 0);
  const {fixtures} = await (await fetch(url+'/api/fixtures',{headers:auth})).json();
  for (const fixture of fixtures) {
    const result = await (await post('investigate/xml',fixture)).json();
    assert.equal(result.summary.events_malformed, 0);
    if (fixture.category === 'phase1_fixture') {
      const expected = read('./expected/phase1/'+fixture.id+'.json');
      assert.deepEqual(result.events, [{...expected, source_sha256:result.provenance.source_sha256}]);
      continue;
    }
    assert.equal(result.events.length, 12);
    assert.equal(result.findings.length, 8);
    assert.equal(result.correlations.length, 6);
    for (const target of ['findings','correlations']) {
      const data = result[target];
      const exported = await (await post('export',{target,format:'jsonl',data})).text();
      assert.deepEqual(exported.trim().split('\n').map(line => JSON.parse(line)), data);
      const csv = await (await post('export',{target,format:'csv',data})).text();
      assert.equal(csv.trim().split('\n').length, data.length + 1);
    }
  }
});

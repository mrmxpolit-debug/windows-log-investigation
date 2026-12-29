import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { loadDetectionRules,runDetectionEngine } from '../server/detectionEngine.ts';
import { reconstruct,findingIndex } from '../server/reconstruction.ts';

const rules = loadDetectionRules();
const sample = () => readFileSync('tests/fixtures/phase33.jsonl','utf8').trim().split('\n').map(x=>JSON.parse(x));
function analyze(events) {
  return reconstruct(events, findingIndex(runDetectionEngine(events,rules).findings));
}
test('stable ordered evidence, mixed PID formats and replay', () => {
  const events = sample();
  const links = analyze(events);
  assert.deepEqual(analyze([...events,...events].reverse()),links);
  assert.deepEqual(links.map(x=>x.kind),['process_lineage','cross_source','cross_source','attack_sequence']);
  assert.deepEqual(links.at(-1).steps.map(s=>s.record_id),['3','5','6']);
  assert.deepEqual(links[0].steps.map(s=>s.pid),['4','5']);
});
for (const boundary of ['4689','4608','4688']) {
  test('process boundary '+boundary, () => {
    const [parent,child] = sample().slice(4,6);
    const marker = {...parent,event_id:boundary,record_id:'99',timestamp_utc:'2026-01-01T00:00:04.500Z'};
    const links = analyze([child,marker,parent]);
    assert.deepEqual(links.filter(x=>x.kind==='process_lineage').map(x=>x.steps[0].record_id),
      boundary==='4688'?['99']:[]);
  });
}
for (const boundary of ['host','session','expiry','logout','reboot']) {
  test('isolates '+boundary, () => {
    const events = sample();
    const end = events.at(-1);
    if (boundary==='host') end.computer='other';
    else if (boundary==='session') end.event_data.SubjectLogonId='120';
    else if (boundary==='expiry') end.timestamp_utc='2026-01-01T02:00:00Z';
    else events.push({...end,event_id:boundary==='logout'?'4634':'4608',record_id:'7',timestamp_utc:'2026-01-01T00:00:05.500Z'});
    assert.ok(analyze(events).every(x=>x.steps.every(s=>s.record_id!=='6')));
  });
}
test('renamed digest is still one source', () => {
  const events=sample();
  events[5].source_sha256='A'.repeat(64);
  assert.ok(!analyze(events).some(x=>x.kind==='cross_source'));
});

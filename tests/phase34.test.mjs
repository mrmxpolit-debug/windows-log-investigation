import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {evaluateRule, loadDetectionRules, runDetectionEngine} from '../server/detectionEngine.ts';

const rules = loadDetectionRules();
const fixture = () => readFileSync('tests/fixtures/phase33.jsonl','utf8').trim().split('\n').map(s=>JSON.parse(s));

test('batch validation preserves individual rule matches and error counts', () => {
  const input = fixture();
  const events = [...input, ...input, null, { ...input[0], source_file:' ' }];
  const result = runDetectionEngine(events, rules);
  assert.equal(result.results.length, 14);
  for (const [i,rule] of rules.entries()) {
    const reference = evaluateRule(rule, events);
    const actual = result.results[i];
    assert.equal(actual.events_evaluated, input.length);
    assert.equal(actual.errors.length, 2);
    assert.deepEqual(actual.errors,reference.errors);
    assert.deepEqual(actual.findings.map(f=>f.id),reference.findings.map(f=>f.id));
  }
});

test('no stale validation across calls and no shared mutable errors', () => {
  const events = fixture();
  assert.equal(runDetectionEngine(events,rules).findings.length,3);
  events[3].source_sha256 = 'invalid';
  const run = runDetectionEngine(events,rules);
  assert.equal(run.findings.length,2);
  run.results[0].errors.push('test');
  assert.equal(run.results[1].errors.length,1);
});

test('inactive rules stay inactive even for malformed input', () => {
  const result = runDetectionEngine([null],[{...rules[0],is_active:false}]).results[0];
  assert.equal(result.events_evaluated,0);
  assert.deepEqual(result.errors,['Rule is inactive; skipped']);
});

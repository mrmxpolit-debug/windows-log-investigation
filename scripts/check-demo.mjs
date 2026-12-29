// Run with Node 24 while the local dashboard is running.
import assert from 'node:assert/strict';

const base = 'http://127.0.0.1:3000/api/';
async function request(route, data) {
  const response = await fetch(base + route, {
    method: data ? 'POST' : 'GET',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
    signal: AbortSignal.timeout(15000),
  });
  assert.ok(response.ok, route + ' returned HTTP ' + response.status);
  return response;
}

const { fixtures } = await (await request('fixtures')).json();
const demo = fixtures.find(f => f.id === 'scenario-multi-stage-intrusion');
assert.ok(demo, 'Missing built-in demo');
const result = await (await request('investigate/xml', {
  xml: demo.xml, sourceFile: demo.sourceFile,
})).json();
assert.equal(result.events.length, 12);
assert.equal(result.summary.events_valid, 12);
assert.equal(result.summary.events_malformed, 0);
const jsonl = await (await request('export', {
  target: 'events', format: 'jsonl', data: result.events,
})).text();
const replay = await (await request('investigate/jsonl', { jsonl })).json();
assert.deepEqual(replay.events, result.events);
for (const key of ['findings', 'correlations']) {
  assert.ok(result[key].length > 0, 'No ' + key);
  assert.equal(replay[key].length, result[key].length, key + ' count changed');
  const csv = await (await request('export', {
    target: key, format: 'csv', data: result[key],
  })).text();
  assert.ok(csv.trim().split(/\r?\n/).length > 1, 'Empty CSV for ' + key);
}
console.log('Demo passed: XML → JSONL → replay, plus CSV exports.');
console.table(result.summary);

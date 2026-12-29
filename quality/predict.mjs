import {readFileSync} from 'node:fs';
import {loadDetectionRules, runDetectionEngine} from '../server/detectionEngine.ts';
const rules = loadDetectionRules();
const run = runDetectionEngine(JSON.parse(readFileSync(0,'utf8')), rules);
if (run.results.some(r => r.errors.length)) throw Error('Rule execution errors');
console.log(JSON.stringify({
  rules: rules.map(r => r.id).sort(),
  hits: run.findings.map(f => [f.event_references[0].record_id, f.rule_id]).sort()
}));

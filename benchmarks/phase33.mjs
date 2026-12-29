import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {loadDetectionRules,runDetectionEngine} from '../server/detectionEngine.ts';
import {loadCorrelationRules,runCorrelationPipeline} from '../server/correlationEngine.ts';
import {findingIndex,reconstruct} from '../server/reconstruction.ts';
const start = performance.now();
const events=readFileSync(process.argv[2],'utf8').trim().split('\n').map(s=>JSON.parse(s));
const groups=events.length/21;
const run=runDetectionEngine(events,loadDetectionRules());
assert.equal(run.findings.length,groups*3);
assert.ok(run.results.every(r=>!r.errors.length));
const correlations=runCorrelationPipeline(run.findings,loadCorrelationRules());
const t=performance.now();
const links=reconstruct(events,findingIndex(run.findings));
for(const [kind,n] of Object.entries({process_lineage:1,cross_source:2,attack_sequence:1}))
  assert.equal(links.filter(l=>l.kind===kind).length,n*groups);
console.log({events:events.length,findings:run.findings.length,clusters:correlations.length,
 links:links.length,totalSeconds:(performance.now()-start)/1000,reconstructionSeconds:(performance.now()-t)/1000,
 maxRSSKiB:process.resourceUsage().maxRSS});

import {createHash} from 'node:crypto';
import {serializeDeterministic} from '../server/normalizer.ts';
const hash = createHash('sha256');
for (const link of links) hash.update(serializeDeterministic(link));
console.log('Link digest',hash.digest('hex'));

// Isolated batch analysis. Read the exact bytes that are hashed, without splitting
// the investigation into chunks that could lose cross-boundary correlations.
import { createReadStream, createWriteStream } from 'node:fs';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { finished } from 'node:stream/promises';
import { join } from 'node:path';
import { normalizeEventXml, validateNormalizedEvent } from './normalizer.ts';
import { loadDetectionRules, runDetectionEngine } from './detectionEngine.ts';
import { loadCorrelationRules, runCorrelationPipeline } from './correlationEngine.ts';
import { findingIndex, reconstruct } from './reconstruction.ts';
import type { NormalizedEvent } from './types.ts';

async function analyze(dir: string, format: string, name: string, expected: string) {
  const events: NormalizedEvent[] = [];
  const hash = createHash('sha256');
  const decoder = new TextDecoder('utf-8', {fatal:true});
  let buffer = '', read = 0;
  function accept(value: unknown) {
    if (++read > 200000) throw Error('record limit');
    const event = value as NormalizedEvent;
    if (validateNormalizedEvent(event).valid) events.push(event);
  }
  function line(text: string) {
    if (!text.trim()) return;
    if (text.length > 1048576) throw Error('line limit');
    let row;
    try { row = JSON.parse(text); } catch { row = null; }
    accept(row);
  }
  for await (const chunk of createReadStream(join(dir,'input'))) {
    hash.update(chunk);
    buffer += decoder.decode(chunk, {stream:true});
    if (format === 'jsonl') {
      const lines = buffer.split('\n');
      buffer = lines.pop()!;
      for (const value of lines) line(value);
      if (buffer.length > 1048576) throw Error('line limit');
    }
  }
  buffer += decoder.decode();
  if (hash.digest('hex') !== expected) throw Error('digest mismatch');
  if (format === 'xml') normalizeEventXml(buffer,name,expected).forEach(accept);
  else line(buffer);
  if (!events.length) throw Error('no valid events');
  const rules = loadDetectionRules(), chains = loadCorrelationRules();
  const {findings, results} = runDetectionEngine(events,rules);
  if (!rules.length || !chains.length || results.some(r=>r.errors.length && rules.find(x=>x.id===r.rule_id)?.is_active))
    throw Error('analysis failed');
  const correlations = runCorrelationPipeline(findings,chains);
  const links = reconstruct(events,findingIndex(findings));
  const output = createWriteStream(join(dir,'results'),{flags:'wx',mode:0o600,flush:true});
  const digest = createHash('sha256');
  let bytes = 0;
  for (const [kind, rows] of [['finding',findings],['correlation',correlations],['link',links]] as const) {
    for (const data of rows) {
      const record = JSON.stringify({kind,data})+'\n';
      bytes += Buffer.byteLength(record);
      if (bytes > 512*1024*1024) throw Error('output limit');
      digest.update(record);
      if (!output.write(record)) await once(output,'drain');
    }
  }
  output.end();
  await finished(output);
  return {results_sha256:digest.digest('hex'),result_bytes:bytes,events_read:read,
    events_valid:events.length, events_malformed:read-events.length,
    findings:findings.length, correlations:correlations.length, links:links.length};
}

process.once('message', async (m: {dir:string; format:string; name:string; sha:string}) => {
  try { process.send!(await analyze(m.dir,m.format,m.name,m.sha)); }
  catch { process.exitCode = 1; }
  finally { process.disconnect?.(); }
});

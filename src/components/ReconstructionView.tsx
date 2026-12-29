import { useState } from 'react';
import type { Reconstruction } from '../../server/reconstruction';

const labels = {
  process_lineage: 'Process lineage',
  attack_sequence: 'Potential attack sequence',
  cross_source: 'Cross-source match',
};

export function ReconstructionView({ links, onExport }: {
  links: Reconstruction[]; onExport: () => void;
}) {
  const [kind, setKind] = useState('all');
  const [limit, setLimit] = useState(12);
  const visible = links.filter(link => kind === 'all' || link.kind === kind);
  return (
    <section className="space-y-3 rounded-xl border border-cyan-900 bg-slate-900 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="mr-auto font-semibold text-cyan-200">Evidence reconstruction ({links.length})</h2>
        <select className="rounded bg-slate-800 p-2 text-sm" aria-label="Relationship type" value={kind}
          onChange={e => { setKind(e.target.value); setLimit(12); }}>
          <option value="all">All relationships</option>
          {Object.entries(labels).map(([id,name]) => <option key={id} value={id}>{name}</option>)}
        </select>
        <button type="button" className="text-sm text-cyan-300 underline" onClick={onExport}>Export all links as JSONL</button>
      </div>
      <p className="text-xs text-slate-400">Review the source records before drawing conclusions. Times follow the source logs.</p>
      {visible.length === 0 && <p>No matching links.</p>}
      {visible.slice(0,limit).map(link => (
        <details key={link.id} className="rounded-lg bg-slate-950 p-3 text-sm">
          <summary className="cursor-pointer break-words">
            <strong>{labels[link.kind]}</strong> · {link.host} · {link.basis} · {link.steps.map(s=>s.event_id).join(' → ')}
          </summary>
          <ol className="ml-4 mt-3 list-decimal space-y-2">
            {link.steps.map(step => <li key={step.source_sha256 + ':' + step.record_id} className="break-all">
              <div>{step.timestamp_utc} · {step.source_file} #{step.record_id} · Event {step.event_id}</div>
              <div className="text-cyan-300">{step.image} {step.pid && 'PID '+step.pid} {step.rule_ids.join(', ')}</div>
              <div className="font-mono text-xs text-slate-400">SHA-256 {step.source_sha256}</div>
            </li>)}
          </ol>
        </details>
      ))}
      {visible.length > limit && <button type="button" onClick={()=>setLimit(limit+12)}>Show more links</button>}
    </section>
  );
}

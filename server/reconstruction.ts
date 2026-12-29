import { createHash } from 'node:crypto';
import type { DetectionFinding, NormalizedEvent } from './types.ts';

type Ref = Pick<NormalizedEvent, 'source_file' | 'source_sha256' | 'record_id'>;
export const recordKey = (e: { [K in keyof Ref]: Ref[K] | null }) => JSON.stringify([e.source_file, e.source_sha256?.toLowerCase(), e.record_id]);
export function findingIndex(findings: DetectionFinding[]) {
  const index = new Map<string, DetectionFinding[]>();
  for (const f of findings) for (const ref of f.event_references) {
    const key = recordKey(ref);
    if (!index.has(key)) index.set(key, []);
    index.get(key)!.push(f);
  }
  return index;
}

function numberKey(value: unknown) {
  if (typeof value !== 'string' || !/^(0x[0-9a-f]+|[0-9]{1,20})$/i.test(value) || value.length > 20) return '';
  const n = BigInt(value);
  return n ? n.toString() : '';
}

type Step = Ref & {
  timestamp_utc: string; event_id: string; pid: string; image: string | null;
  rule_ids: string[]; finding_ids: string[];
};
type Row = { time: number; step: Step };
export type Reconstruction = {
  id: string; kind: 'process_lineage' | 'cross_source' | 'attack_sequence';
  host: string; basis: string; steps: Step[];
};

// Input is the validated investigation batch. Never derive chronology from collection time.
export function reconstruct(events: NormalizedEvent[], index: ReturnType<typeof findingIndex>) {
  const result: Reconstruction[] = [];
  const processes = new Map<string, Row>();
  const identities = new Map<string, { last?: Row; login?: Row; execution?: [Row, Row] }>();
  const boots = new Map<string, number>();
  const seen = new Set<string>();
  const ordered = events.filter(e => e.timestamp_utc && e.record_id?.trim() && e.event_id)
    .map(e => ({ e, time: Date.parse(e.timestamp_utc!), key: recordKey(e) }))
    .sort((a,b) => a.time - b.time || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  for (const {e, time, key} of ordered) {
    const host = e.computer?.trim().toLowerCase();
    if (!host || host === '-' || host === 'unknown' || !Number.isFinite(time) || seen.has(key)) continue;
    seen.add(key);
    const id = e.event_id!;
    if (id === '4608') boots.set(host, (boots.get(host) ?? 0) + 1);
    const scope = JSON.stringify([host, boots.get(host) ?? 0]);
    const data = e.event_data;
    const pid = numberKey(e.process_id || (id === '4688' ? data.NewProcessId : data.ProcessId));
    if (id === '4689') { processes.delete(scope + pid); continue; }
    const matches = index.get(key) ?? [];
    const step: Step = {source_file:e.source_file, source_sha256:e.source_sha256, record_id:e.record_id,
      timestamp_utc:e.timestamp_utc!, event_id:id, pid, image:e.process_path,
      rule_ids:matches.map(f=>f.rule_id).sort(), finding_ids:matches.map(f=>f.id).sort()};
    const row = {time,step};
    function link(kind: Reconstruction['kind'], basis: string, rows: Row[]) {
      const steps = rows.map(r=>r.step);
      const digest = createHash('sha256').update(JSON.stringify([kind, ...steps.map(recordKey)])).digest('hex');
      result.push({id:kind+'.'+digest.slice(0,24),kind,host:host!,basis,steps});
    }
    if (id === '4688' && pid) {
      const parentId = numberKey(e.parent_process_id || data.ParentProcessId || data.ProcessId);
      const parent = processes.get(scope + parentId);
      if (parent && parentId !== pid && parent.time < time && time - parent.time <= 3600000)
        link('process_lineage', 'Parent PID ' + parentId, [parent,row]);
      processes.set(scope + pid,row);
    }
    const session = numberKey(id === '4624' || id === '4634' ? data.TargetLogonId : data.SubjectLogonId ?? data.LogonId);
    const rawSid = id === '4624' ? data.TargetUserSid : data.SubjectUserSid ?? e.user_sid;
    const sid = typeof rawSid === 'string' && /^S-1-\d+(-\d+)+$/i.test(rawSid) &&
      !['S-1-0-0','S-1-5-18','S-1-5-19','S-1-5-20'].includes(rawSid.toUpperCase()) ? rawSid.toUpperCase() : '';
    const basis = session ? 'Logon ID '+session : sid ? 'SID '+sid : '';
    if (!basis) continue;
    const identity = scope + basis;
    if (id === '4634' || id === '4647') { identities.delete(identity); continue; }
    if (!matches.length) continue;
    if (!identities.has(identity)) identities.set(identity,{});
    const state = identities.get(identity)!;
    const prev = state.last;
    if (prev && prev.time < time && time-prev.time <= 300000 &&
        prev.step.source_sha256.toLowerCase() !== e.source_sha256.toLowerCase())
      link('cross_source',basis,[prev,row]);
    state.last = row;
    const has = (suffix:string) => step.rule_ids.includes('win-sec-'+suffix);
    if (has('0002')) { state.login = row; state.execution = undefined; }
    else if ((has('0003') || has('0004')) && state.login && state.login.time < time &&
             time-state.login.time <= 1800000) state.execution = [state.login,row];
    else if ((has('0005') || has('0008') || has('0012')) && state.execution &&
             state.execution[1].time < time && time-state.execution[0].time <= 3600000)
      link('attack_sequence',basis,[...state.execution,row]);
  }
  return result;
}

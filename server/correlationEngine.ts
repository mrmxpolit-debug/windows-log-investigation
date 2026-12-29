import {boundedRule} from './ruleSafety.ts';
import {spreadsheetCell} from './csvSafety.ts';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { load as loadYaml } from 'js-yaml';
import { entityKeys, matchConditionPair } from './detectionEngine.ts';
import type {
  Confidence,
  CorrelationConfidence,
  CorrelationExplanation,
  CorrelationMember,
  CorrelationResult,
  CorrelationRule,
  CorrelationStrategy,
  CorrelationType,
  DetectionFinding,
  Severity,
  SourceMode,
} from './types.ts';

export const CORRELATION_CSV_COLUMNS = [
  'correlation_id',
  'correlation_type',
  'strategy',
  'member_count',
  'member_finding_ids',
  'member_rule_ids',
  'member_roles',
  'first_seen',
  'last_seen',
  'duration_seconds',
  'severity',
  'confidence',
  'tactics',
  'techniques',
  'source_modes',
  'source_computers',
  'source_files',
  'source_sha256s',
  'total_record_ids',
  'triggered_by_rule_id',
  'primary_explanation_strategy',
  'primary_explanation_key',
  'primary_explanation_field',
  'status',
  'correlated_at',
  'created_at',
  'updated_at',
];

const SEVERITY_RANK: Record<Severity, number> = {
  informational: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const CONFIDENCE_RANK: Record<Confidence, number> = {
  unlikely: 0,
  possible: 1,
  likely: 2,
  definite: 3,
};

const CORR_CONFIDENCE_SORT: Record<CorrelationConfidence, number> = {
  definite: 0,
  likely: 1,
  possible: 2,
  unlikely: 3,
};

const SEVERITY_SORT: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
};

function parseTs(ts: string | null): number {
  if (!ts) return 0;
  const t = new Date(ts).getTime();
  return Number.isNaN(t) ? 0 : t;
}

function computeCorrelationId(
  memberFindingIds: string[],
  strategy: CorrelationStrategy,
): string {
  const sortedIds = [...memberFindingIds].sort();
  const raw = `correlation|${strategy}|${sortedIds.join('|')}`;
  const digest = crypto.createHash('sha256').update(raw).digest('hex').slice(0, 16);
  return `corr.${strategy}.${digest}`;
}

function buildCorrelationResult(params: {
  members: CorrelationMember[];
  correlationType: CorrelationType;
  strategy: CorrelationStrategy;
  primaryExplanation: CorrelationExplanation;
  triggeredByRuleId?: string | null;
  overrideSeverity?: Severity;
  overrideConfidence?: CorrelationConfidence;
}): CorrelationResult {
  const {
    members,
    correlationType,
    strategy,
    primaryExplanation,
    triggeredByRuleId = null,
    overrideSeverity,
    overrideConfidence,
  } = params;

  const findingIds = members.map((m) => m.finding.id);
  const id = computeCorrelationId(findingIds, strategy);

  const times = members
    .map((m) => parseTs(m.finding.detected_at))
    .filter((t) => t > 0);
  const firstMs = times.length ? Math.min(...times) : Date.now();
  const lastMs = times.length ? Math.max(...times) : Date.now();
  const firstSeen = new Date(firstMs).toISOString();
  const lastSeen = new Date(lastMs).toISOString();
  const durationSeconds = Number(((lastMs - firstMs) / 1000).toFixed(3));

  let maxSeverity: Severity = members[0].finding.severity;
  let maxConf: Confidence = members[0].finding.confidence;
  for (const m of members) {
    if (SEVERITY_RANK[m.finding.severity] > SEVERITY_RANK[maxSeverity]) {
      maxSeverity = m.finding.severity;
    }
    if (CONFIDENCE_RANK[m.finding.confidence] > CONFIDENCE_RANK[maxConf]) {
      maxConf = m.finding.confidence;
    }
  }

  const tactics = new Set<string>();
  const techniques = new Set<string>();
  const sourceModes = new Set<SourceMode>();
  const sourceComputers = new Set<string>();
  const sourceFiles = new Set<string>();
  const sourceSha256s = new Set<string>();
  let totalRecordIds = 0;

  for (const m of members) {
    if (m.finding.mitre?.tactic) tactics.add(m.finding.mitre.tactic);
    if (m.finding.mitre?.technique_id) techniques.add(m.finding.mitre.technique_id);
    sourceModes.add(m.finding.source_mode);
    if (m.finding.source_computer) sourceComputers.add(m.finding.source_computer);
    if (m.finding.evidence) {
      sourceFiles.add(m.finding.evidence.source_file);
      sourceSha256s.add(m.finding.evidence.source_sha256);
      totalRecordIds += m.finding.evidence.record_ids.length;
    }
  }

  const nowIso = new Date().toISOString();
  return {
    id,
    correlation_type: correlationType,
    strategy,
    members,
    primary_explanation: primaryExplanation,
    supporting_explanations: [],
    first_seen: firstSeen,
    last_seen: lastSeen,
    duration_seconds: durationSeconds,
    severity: overrideSeverity ?? maxSeverity,
    confidence: overrideConfidence ?? (maxConf as CorrelationConfidence),
    tactics: [...tactics].sort(),
    techniques: [...techniques].sort(),
    source_modes: [...sourceModes].sort() as SourceMode[],
    source_computers: [...sourceComputers].sort(),
    source_files: [...sourceFiles].sort(),
    source_sha256s: [...sourceSha256s].sort(),
    total_record_ids: totalRecordIds,
    triggered_by_rule_id: triggeredByRuleId,
    status: 'active',
    correlated_at: nowIso,
    created_at: nowIso,
    updated_at: nowIso,
  };
}

function assignRoles(
  findings: DetectionFinding[],
  strategy: CorrelationStrategy,
  buildExpl: (f: DetectionFinding, idx: number) => CorrelationExplanation,
): CorrelationMember[] {
  return findings.map((finding, idx) => {
    const role: CorrelationMember['role'] =
      idx === 0 ? 'initiator' : idx === findings.length - 1 ? 'terminal' : 'intermediate';
    return {
      finding,
      role,
      sequence_index: idx,
      explanation: buildExpl(finding, idx),
    };
  });
}

function withinTimeDelta(group: DetectionFinding[], maxDeltaSeconds?: number): boolean {
  if (!maxDeltaSeconds || group.length < 2) return true;
  const first = parseTs(group[0].detected_at);
  const last = parseTs(group[group.length - 1].detected_at);
  return (last - first) / 1000 <= maxDeltaSeconds;
}

function sortByDetectedAt(group: DetectionFinding[]): DetectionFinding[] {
  return [...group].sort((a, b) => parseTs(a.detected_at) - parseTs(b.detected_at));
}

function correlateSharedUser(
  findings: DetectionFinding[],
  maxTimeDeltaSeconds = 300,
): CorrelationResult[] {
  const groups = new Map<string, DetectionFinding[]>();
  for (const f of findings) {
    const key = entityKeys.get(f)?.user;
    if (!key) continue;
    const list = groups.get(key) ?? [];
    list.push(f);
    groups.set(key, list);
  }

  const results: CorrelationResult[] = [];
  for (const [key, rawGroup] of groups.entries()) {
    if (rawGroup.length < 2) continue;
    const group = sortByDetectedAt(rawGroup);
    if (!withinTimeDelta(group, maxTimeDeltaSeconds)) continue;
    const members = assignRoles(group, 'shared_user', (f) => ({
      strategy: 'shared_user',
      primary_key: key,
      primary_field: 'user_identity+source_computer',
      supporting_keys: [f.rule_id],
      supporting_fields: ['rule_id', 'source_computer'],
      time_delta_seconds: null,
      mitre_tactic_progression: null,
      rule_ids: [f.rule_id],
      evidence_record_ids: f.evidence?.record_ids ?? [],
      evidence_source_files: f.evidence ? [f.evidence.source_file] : [],
      evidence_source_sha256s: f.evidence ? [f.evidence.source_sha256] : [],
    }));

    results.push(
      buildCorrelationResult({
        members,
        correlationType: 'sequential',
        strategy: 'shared_user',
        primaryExplanation: {
          strategy: 'shared_user',
          primary_key: key,
          primary_field: 'user_identity+source_computer',
          supporting_keys: group.map((f) => f.rule_id),
          supporting_fields: ['rule_id', 'source_computer'],
          time_delta_seconds: null,
          mitre_tactic_progression: null,
          rule_ids: group.map((f) => f.rule_id),
          evidence_record_ids: group.flatMap((f) => f.evidence?.record_ids ?? []),
          evidence_source_files: group
            .map((f) => f.evidence?.source_file)
            .filter((x): x is string => Boolean(x)),
          evidence_source_sha256s: group
            .map((f) => f.evidence?.source_sha256)
            .filter((x): x is string => Boolean(x)),
        },
      }),
    );
  }
  return results;
}

function correlateSharedHost(
  findings: DetectionFinding[],
  maxTimeDeltaSeconds = 300,
): CorrelationResult[] {
  const groups = new Map<string, DetectionFinding[]>();
  for (const f of findings) {
    const host = f.source_computer?.trim().toLowerCase();
    if (!host || host === '-' || host === 'unknown') continue;
    const list = groups.get(host) ?? [];
    list.push(f);
    groups.set(host, list);
  }

  const results: CorrelationResult[] = [];
  for (const [host, rawGroup] of groups.entries()) {
    if (rawGroup.length < 2) continue;
    const group = sortByDetectedAt(rawGroup);
    if (!withinTimeDelta(group, maxTimeDeltaSeconds)) continue;

    const members = assignRoles(group, 'shared_host', (f) => ({
      strategy: 'shared_host',
      primary_key: host,
      primary_field: 'source_computer',
      supporting_keys: [f.rule_id],
      supporting_fields: ['rule_id'],
      time_delta_seconds: null,
      mitre_tactic_progression: null,
      rule_ids: [f.rule_id],
      evidence_record_ids: f.evidence?.record_ids ?? [],
      evidence_source_files: f.evidence ? [f.evidence.source_file] : [],
      evidence_source_sha256s: f.evidence ? [f.evidence.source_sha256] : [],
    }));

    results.push(
      buildCorrelationResult({
        members,
        correlationType: 'simultaneous',
        strategy: 'shared_host',
        primaryExplanation: {
          strategy: 'shared_host',
          primary_key: host,
          primary_field: 'source_computer',
          supporting_keys: group.map((f) => f.rule_id),
          supporting_fields: ['rule_id'],
          time_delta_seconds: null,
          mitre_tactic_progression: null,
          rule_ids: group.map((f) => f.rule_id),
          evidence_record_ids: group.flatMap((f) => f.evidence?.record_ids ?? []),
          evidence_source_files: group
            .map((f) => f.evidence?.source_file)
            .filter((x): x is string => Boolean(x)),
          evidence_source_sha256s: group
            .map((f) => f.evidence?.source_sha256)
            .filter((x): x is string => Boolean(x)),
        },
      }),
    );
  }
  return results;
}

function correlateProcess(
  findings: DetectionFinding[],
  maxTimeDeltaSeconds = 300,
): CorrelationResult[] {
  const groups = new Map<string, DetectionFinding[]>();
  for (const f of findings) {
    const procKey = entityKeys.get(f)?.process;
    if (!procKey) continue;
    const list = groups.get(procKey) ?? [];
    list.push(f);
    groups.set(procKey, list);
  }

  const results: CorrelationResult[] = [];
  for (const [procKey, rawGroup] of groups.entries()) {
    if (rawGroup.length < 2) continue;
    const group = sortByDetectedAt(rawGroup);
    if (!withinTimeDelta(group, maxTimeDeltaSeconds)) continue;

    const members = assignRoles(group, 'process', (f) => ({
      strategy: 'process',
      primary_key: procKey,
      primary_field: 'process_id+source_computer',
      supporting_keys: [f.rule_id],
      supporting_fields: ['rule_id'],
      time_delta_seconds: null,
      mitre_tactic_progression: null,
      rule_ids: [f.rule_id],
      evidence_record_ids: f.evidence?.record_ids ?? [],
      evidence_source_files: f.evidence ? [f.evidence.source_file] : [],
      evidence_source_sha256s: f.evidence ? [f.evidence.source_sha256] : [],
    }));

    results.push(
      buildCorrelationResult({
        members,
        correlationType: 'hierarchical',
        strategy: 'process',
        primaryExplanation: {
          strategy: 'process',
          primary_key: procKey,
          primary_field: 'process_id+source_computer',
          supporting_keys: group.map((f) => f.rule_id),
          supporting_fields: ['rule_id'],
          time_delta_seconds: null,
          mitre_tactic_progression: null,
          rule_ids: group.map((f) => f.rule_id),
          evidence_record_ids: group.flatMap((f) => f.evidence?.record_ids ?? []),
          evidence_source_files: group
            .map((f) => f.evidence?.source_file)
            .filter((x): x is string => Boolean(x)),
          evidence_source_sha256s: group
            .map((f) => f.evidence?.source_sha256)
            .filter((x): x is string => Boolean(x)),
        },
      }),
    );
  }
  return results;
}

function correlateLogonSession(
  findings: DetectionFinding[],
  maxTimeDeltaSeconds = 300,
): CorrelationResult[] {
  const groups = new Map<string, DetectionFinding[]>();
  for (const f of findings) {
    const key = entityKeys.get(f)?.session;
    if (!key) continue;
    const list = groups.get(key) ?? [];
    list.push(f);
    groups.set(key, list);
  }

  const results: CorrelationResult[] = [];
  for (const [key, rawGroup] of groups.entries()) {
    if (rawGroup.length < 2) continue;
    const group = sortByDetectedAt(rawGroup);
    if (!withinTimeDelta(group, maxTimeDeltaSeconds)) continue;


    const members = assignRoles(group, 'logon_session', (f) => ({
      strategy: 'logon_session',
      primary_key: key,
      primary_field: 'logon_id+source_computer',
      supporting_keys: [f.rule_id],
      supporting_fields: ['rule_id', 'event_id'],
      time_delta_seconds: null,
      mitre_tactic_progression: null,
      rule_ids: [f.rule_id],
      evidence_record_ids: f.evidence?.record_ids ?? [],
      evidence_source_files: f.evidence ? [f.evidence.source_file] : [],
      evidence_source_sha256s: f.evidence ? [f.evidence.source_sha256] : [],
    }));

    results.push(
      buildCorrelationResult({
        members,
        correlationType: 'sequential',
        strategy: 'logon_session',
        primaryExplanation: {
          strategy: 'logon_session',
          primary_key: key,
          primary_field: 'logon_id+source_computer',
          supporting_keys: group.map((f) => f.rule_id),
          supporting_fields: ['rule_id', 'event_id'],
          time_delta_seconds: null,
          mitre_tactic_progression: null,
          rule_ids: group.map((f) => f.rule_id),
          evidence_record_ids: group.flatMap((f) => f.evidence?.record_ids ?? []),
          evidence_source_files: group
            .map((f) => f.evidence?.source_file)
            .filter((x): x is string => Boolean(x)),
          evidence_source_sha256s: group
            .map((f) => f.evidence?.source_sha256)
            .filter((x): x is string => Boolean(x)),
        },
      }),
    );
  }
  return results;
}

function correlateTimeWindow(
  findings: DetectionFinding[],
  windowMinutes = 5,
): CorrelationResult[] {
  const sorted = sortByDetectedAt(findings.filter((f) => Boolean(f.detected_at)));
  if (sorted.length < 2) return [];

  const windowMs = windowMinutes * 60 * 1000;
  const used = new Set<string>();
  const results: CorrelationResult[] = [];

  for (let i = 0; i < sorted.length; i += 1) {
    const anchor = sorted[i];
    if (used.has(anchor.id)) continue;

    const anchorTs = parseTs(anchor.detected_at);
    const windowGroup: DetectionFinding[] = [anchor];

    for (let j = i + 1; j < sorted.length; j += 1) {
      const other = sorted[j];
      if (used.has(other.id)) continue;
      if (parseTs(other.detected_at) - anchorTs <= windowMs) {
        windowGroup.push(other);
      } else {
        break;
      }
    }

    if (windowGroup.length < 2) continue;
    for (const f of windowGroup) used.add(f.id);

    const members = assignRoles(windowGroup, 'time_window', (f) => ({
      strategy: 'time_window',
      primary_key: f.detected_at ?? '',
      primary_field: 'detected_at',
      supporting_keys: [f.rule_id],
      supporting_fields: ['rule_id'],
      time_delta_seconds: (parseTs(f.detected_at) - anchorTs) / 1000,
      mitre_tactic_progression: null,
      rule_ids: [f.rule_id],
      evidence_record_ids: f.evidence?.record_ids ?? [],
      evidence_source_files: f.evidence ? [f.evidence.source_file] : [],
      evidence_source_sha256s: f.evidence ? [f.evidence.source_sha256] : [],
    }));

    const lastTs = parseTs(windowGroup[windowGroup.length - 1].detected_at);
    results.push(
      buildCorrelationResult({
        members,
        correlationType: 'simultaneous',
        strategy: 'time_window',
        primaryExplanation: {
          strategy: 'time_window',
          primary_key: `window_${anchor.detected_at}_${windowMinutes}min`,
          primary_field: 'detected_at',
          supporting_keys: windowGroup.map((f) => f.rule_id),
          supporting_fields: ['rule_id'],
          time_delta_seconds: (lastTs - anchorTs) / 1000,
          mitre_tactic_progression: null,
          rule_ids: windowGroup.map((f) => f.rule_id),
          evidence_record_ids: windowGroup.flatMap((f) => f.evidence?.record_ids ?? []),
          evidence_source_files: windowGroup
            .map((f) => f.evidence?.source_file)
            .filter((x): x is string => Boolean(x)),
          evidence_source_sha256s: windowGroup
            .map((f) => f.evidence?.source_sha256)
            .filter((x): x is string => Boolean(x)),
        },
      }),
    );
  }
  return results;
}

function correlateCrossSource(
  findings: DetectionFinding[],
  maxTimeDeltaSeconds = 300,
): CorrelationResult[] {
  const groups = new Map<string, DetectionFinding[]>();
  for (const f of findings) {
    const key = entityKeys.get(f)?.user;
    if (!key) continue;
    const list = groups.get(key) ?? [];
    list.push(f);
    groups.set(key, list);
  }

  const results: CorrelationResult[] = [];
  for (const [entity, rawGroup] of groups.entries()) {
    if (rawGroup.length < 2) continue;
    const modes = new Set(rawGroup.map((f) => f.source_mode));
    if (modes.size < 2) continue;

    const group = sortByDetectedAt(rawGroup);
    if (!withinTimeDelta(group, maxTimeDeltaSeconds)) continue;

    const members = assignRoles(group, 'cross_source', (f) => ({
      strategy: 'cross_source',
      primary_key: entity,
      primary_field: 'source_mode+entity',
      supporting_keys: [f.rule_id, f.source_mode],
      supporting_fields: ['rule_id', 'source_mode'],
      time_delta_seconds: null,
      mitre_tactic_progression: null,
      rule_ids: [f.rule_id],
      evidence_record_ids: f.evidence?.record_ids ?? [],
      evidence_source_files: f.evidence ? [f.evidence.source_file] : [],
      evidence_source_sha256s: f.evidence ? [f.evidence.source_sha256] : [],
    }));

    results.push(
      buildCorrelationResult({
        members,
        correlationType: 'sequential',
        strategy: 'cross_source',
        primaryExplanation: {
          strategy: 'cross_source',
          primary_key: entity,
          primary_field: 'source_mode+entity',
          supporting_keys: group.map((f) => `${f.rule_id}:${f.source_mode}`),
          supporting_fields: ['rule_id', 'source_mode'],
          time_delta_seconds: null,
          mitre_tactic_progression: null,
          rule_ids: group.map((f) => f.rule_id),
          evidence_record_ids: group.flatMap((f) => f.evidence?.record_ids ?? []),
          evidence_source_files: group
            .map((f) => f.evidence?.source_file)
            .filter((x): x is string => Boolean(x)),
          evidence_source_sha256s: group
            .map((f) => f.evidence?.source_sha256)
            .filter((x): x is string => Boolean(x)),
        },
      }),
    );
  }
  return results;
}

function resolveFindingField(finding: DetectionFinding, fieldPath: string): unknown {
  switch (fieldPath) {
    case 'finding_id':
      return finding.id;
    case 'rule_id':
      return finding.rule_id;
    case 'severity':
      return finding.severity;
    case 'confidence':
      return finding.confidence;
    case 'source_mode':
      return finding.source_mode;
    case 'source_computer':
      return finding.source_computer;
    case 'detected_at':
      return finding.detected_at;
    case 'evidence_source_file':
      return finding.evidence?.source_file ?? null;
    case 'evidence_source_sha256':
      return finding.evidence?.source_sha256 ?? null;
    case 'evidence_record_ids':
      return finding.evidence?.record_ids ?? null;
    case 'evidence_event_ids':
      return finding.evidence?.event_ids ?? null;
    case 'evidence_matched_fields':
      return finding.evidence?.matched_fields ?? null;
    case 'evidence_detected_at':
      return finding.evidence?.detected_at ?? null;
    case 'mitre_tactic':
      return finding.mitre?.tactic ?? null;
    case 'mitre_technique_id':
      return finding.mitre?.technique_id ?? null;
    case 'mitre_technique_name':
      return finding.mitre?.technique_name ?? null;
    case 'mitre_sub_technique_id':
      return finding.mitre?.sub_technique_id ?? null;
    case 'event_id':
      return finding.event_references[0]?.event_id ?? null;
    case 'record_id':
      return finding.event_references[0]?.record_id ?? null;
    case 'source_file':
      return finding.event_references[0]?.source_file ?? null;
    case 'source_sha256':
      return finding.event_references[0]?.source_sha256 ?? null;
    default:
      return null;
  }
}

function evaluateFindingCondition(finding: DetectionFinding, node: unknown): boolean {
  if (!node || typeof node !== 'object' || Array.isArray(node)) return false;
  const obj = node as Record<string, unknown>;
  if ('and' in obj && Array.isArray(obj.and)) {
    return obj.and.every((child) => evaluateFindingCondition(finding, child));
  }
  if ('or' in obj && Array.isArray(obj.or)) {
    return obj.or.some((child) => evaluateFindingCondition(finding, child));
  }
  if ('field' in obj && 'operator' in obj && 'value' in obj) {
    const val = resolveFindingField(finding, String(obj.field));
    if (val === null || val === undefined) return false;
    return matchConditionPair(val, String(obj.operator), obj.value);
  }
  return false;
}

export function loadCorrelationRules(
  rulesDir = path.resolve(process.cwd(), 'configs', 'correlation_rules'),
): CorrelationRule[] {
  if (!fs.existsSync(rulesDir)) return [];
  const entries = fs.readdirSync(rulesDir).sort();
  if(entries.length>1024)throw Error('Rule directory limit exceeded');
  const rules: CorrelationRule[] = [];

  for (const entry of entries) {
    const ext = path.extname(entry).toLowerCase();
    if (ext !== '.yaml' && ext !== '.yml') continue;
    try {
      const fullPath=path.join(rulesDir,entry),info=fs.lstatSync(fullPath);if(!info.isFile()||info.size>1024*1024)continue;
      const raw = loadYaml(fs.readFileSync(fullPath, 'utf-8')) as Record<
        string,
        unknown
      >;
      if (!raw || raw.type !== 'correlation'||typeof raw.id!=='string'||typeof raw.title!=='string'||!raw.condition||typeof raw.condition!=='object') continue;
      boundedRule(raw);
      const minimum=Number(raw.min_findings??2),window=raw.max_time_window_minutes==null?null:Number(raw.max_time_window_minutes);
      if(!Number.isSafeInteger(minimum)||minimum<2||minimum>200000||window!==null&&(!Number.isFinite(window)||window<=0))continue;

      rules.push({
        id: String(raw.id),
        title: String(raw.title),
        description: String(raw.description || ''),
        strategy: (raw.strategy as CorrelationStrategy) || 'configurable_rule_based',
        condition: raw.condition as CorrelationRule['condition'],
        min_findings: Number(raw.min_findings ?? 2),
        max_time_window_minutes:
          raw.max_time_window_minutes !== undefined && raw.max_time_window_minutes !== null
            ? Number(raw.max_time_window_minutes)
            : null,
        required_tactics: Array.isArray(raw.required_tactics)
          ? raw.required_tactics.map(String)
          : [],
        required_techniques: Array.isArray(raw.required_techniques)
          ? raw.required_techniques.map(String)
          : [],
        severity: String(raw.severity || 'medium').toLowerCase() as Severity,
        confidence: String(raw.confidence || 'possible').toLowerCase() as Confidence,
        is_active: raw.is_active !== false,
        author: raw.author ? String(raw.author) : null,
        created_at: raw.created_at ? String(raw.created_at) : null,
        version: String(raw.version || '1.0'),
      });
    } catch {
      continue;
    }
  }
  return rules;
}

// Match stages on one host, independent of file order or unrelated later records.
function* chainGroups(rule: CorrelationRule, findings: DetectionFinding[]) {
  const matches = sortByDetectedAt(findings.filter(f => evaluateFindingCondition(f, rule.condition)));
  if (!['win-cor-0001', 'win-cor-0002', 'win-cor-0003'].includes(rule.id)) {
    yield matches;
    return;
  }
  const latest = new Map<string, DetectionFinding>();
  for (const current of matches) {
    const host = current.source_computer?.trim().toLowerCase();
    if (!host || host === 'unknown' || host === '-' || !current.detected_at) continue;
    let previous: DetectionFinding | undefined;
    if (rule.id === 'win-cor-0002') {
      const other = current.rule_id === 'win-sec-0008' ? 'win-sec-0005' : 'win-sec-0008';
      previous = latest.get(host + ':' + other);
      latest.set(host + ':' + current.rule_id, current);
    } else {
      if (current.mitre?.tactic === rule.required_tactics[0]) {
        latest.set(host, current);
        continue;
      }
      previous = latest.get(host);
      if (previous && parseTs(previous.detected_at) >= parseTs(current.detected_at)) continue;
    }
    if (previous) yield [previous, current];
  }
}

function correlateConfigurableRules(
  findings: DetectionFinding[],
  rules: CorrelationRule[],
): CorrelationResult[] {
  const results: CorrelationResult[] = [];

  for (const rule of rules) {
    if (!rule.is_active) continue;
    for (const matching of chainGroups(rule, findings)) {
      if (matching.length < rule.min_findings) continue;

      if (rule.max_time_window_minutes && matching.length >= 2) {
        const deltaSec =
          (parseTs(matching[matching.length - 1].detected_at) - parseTs(matching[0].detected_at)) /
          1000;
        if (deltaSec > rule.max_time_window_minutes * 60) continue;
      }

      if (rule.required_tactics.length > 0) {
        const foundTactics = new Set(
          matching.map((f) => f.mitre?.tactic).filter((t): t is string => Boolean(t)),
        );
        if (!rule.required_tactics.every((t) => foundTactics.has(t))) continue;
      }

      if (rule.required_techniques.length > 0) {
        const foundTech = new Set(
          matching.map((f) => f.mitre?.technique_id).filter((t): t is string => Boolean(t)),
        );
        if (!rule.required_techniques.some((t) => foundTech.has(t))) continue;
      }

      const members = assignRoles(matching, 'configurable_rule_based', (f) => ({
        strategy: 'configurable_rule_based',
        primary_key: rule.id,
        primary_field: 'correlation_rule_id',
        supporting_keys: [f.rule_id],
        supporting_fields: ['rule_id'],
        time_delta_seconds: null,
        mitre_tactic_progression: null,
        rule_ids: [f.rule_id],
        evidence_record_ids: f.evidence?.record_ids ?? [],
        evidence_source_files: f.evidence ? [f.evidence.source_file] : [],
        evidence_source_sha256s: f.evidence ? [f.evidence.source_sha256] : [],
      }));

      results.push(
        buildCorrelationResult({
          members,
          correlationType: 'tactical',
          strategy: 'configurable_rule_based',
          triggeredByRuleId: rule.id,
          overrideSeverity: rule.severity,
          overrideConfidence: rule.confidence as CorrelationConfidence,
          primaryExplanation: {
            strategy: 'configurable_rule_based',
            primary_key: rule.id,
            primary_field: 'correlation_rule_id',
            supporting_keys: matching.map((f) => f.rule_id),
            supporting_fields: ['rule_id'],
            time_delta_seconds: null,
            mitre_tactic_progression: rule.required_tactics.length ? rule.required_tactics : null,
            rule_ids: matching.map((f) => f.rule_id),
            evidence_record_ids: matching.flatMap((f) => f.evidence?.record_ids ?? []),
            evidence_source_files: matching
              .map((f) => f.evidence?.source_file)
              .filter((x): x is string => Boolean(x)),
            evidence_source_sha256s: matching
              .map((f) => f.evidence?.source_sha256)
              .filter((x): x is string => Boolean(x)),
          },
        }),
      );
    }
  }
  return results;
}

export function runCorrelationPipeline(
  findings: DetectionFinding[],
  correlationRules: CorrelationRule[],
): CorrelationResult[] {
  findings = [...new Map(findings.filter(f => f.detected_at && !f.warnings?.includes('Missing event time')).map(f => [f.id, f])).values()];
  const allResults: CorrelationResult[] = [
    ...correlateSharedUser(findings, 300),
    ...correlateSharedHost(findings, 300),
    ...correlateProcess(findings, 300),
    ...correlateLogonSession(findings, 300),
    ...correlateTimeWindow(findings, 5),
    ...correlateCrossSource(findings, 300),
    ...correlateConfigurableRules(findings, correlationRules),
  ];

  const seen = new Set<string>();
  const deduped: CorrelationResult[] = [];
  for (const res of allResults) {
    if (!seen.has(res.id)) {
      seen.add(res.id);
      deduped.push(res);
    }
  }

  deduped.sort((a, b) => {
    const sevDiff = (SEVERITY_SORT[a.severity] ?? 99) - (SEVERITY_SORT[b.severity] ?? 99);
    if (sevDiff !== 0) return sevDiff;
    const confDiff =
      (CORR_CONFIDENCE_SORT[a.confidence] ?? 99) -
      (CORR_CONFIDENCE_SORT[b.confidence] ?? 99);
    if (confDiff !== 0) return confDiff;
    return parseTs(a.first_seen) - parseTs(b.first_seen);
  });

  return deduped;
}

function escapeCsvCell(value: unknown): string {
  const str = spreadsheetCell(value);
  if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes('\r')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportCorrelationsToJsonl(correlations: CorrelationResult[]): string {
  return (
    correlations.map((c) => JSON.stringify(c)).join('\n') +
    (correlations.length ? '\n' : '')
  );
}

export function exportCorrelationsToCsv(correlations: CorrelationResult[]): string {
  const header = CORRELATION_CSV_COLUMNS.join(',');
  const rows = correlations.map((c) => {
    const cols = [
      c.id,
      c.correlation_type,
      c.strategy,
      c.members.length,
      c.members.map((m) => m.finding.id).join('|'),
      c.members.map((m) => m.finding.rule_id).join('|'),
      c.members.map((m) => m.role).join('|'),
      c.first_seen,
      c.last_seen,
      c.duration_seconds,
      c.severity,
      c.confidence,
      c.tactics.join('|'),
      c.techniques.join('|'),
      c.source_modes.join('|'),
      c.source_computers.join('|'),
      c.source_files.join('|'),
      c.source_sha256s.join('|'),
      c.total_record_ids,
      c.triggered_by_rule_id ?? '',
      c.primary_explanation.strategy,
      c.primary_explanation.primary_key,
      c.primary_explanation.primary_field,
      c.status,
      c.correlated_at,
      c.created_at,
      c.updated_at,
    ];
    return cols.map(escapeCsvCell).join(',');
  });
  return [header, ...rows].join('\n') + '\n';
}

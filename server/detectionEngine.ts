import {boundedRule} from './ruleSafety.ts';
import {spreadsheetCell} from './csvSafety.ts';
import { serializeDeterministic, validateNormalizedEvent } from './normalizer.ts';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { load as loadYaml } from 'js-yaml';
import type {
  ConditionNode,
  ConditionOperator,
  Confidence,
  DetectionExecutionResult,
  DetectionFinding,
  DetectionRule,
  MITREMapping,
  NormalizedEvent,
  Severity,
  SourceMode,
  ThresholdConfig,
} from './types.ts';

const VALID_SEVERITIES = new Set<string>([
  'critical',
  'high',
  'medium',
  'low',
  'informational',
]);
const VALID_CONFIDENCES = new Set<string>([
  'definite',
  'likely',
  'possible',
  'unlikely',
]);
const VALID_SOURCE_MODES = new Set<string>([
  'offline_evtx',
  'live_windows_event',
]);
const VALID_OPERATORS = new Set<string>([
  '==',
  '!=',
  '>',
  '<',
  '>=',
  '<=',
  'contains',
  'startswith',
  'endswith',
]);
const REQUIRED_RULE_KEYS = [
  'id',
  'title',
  'description',
  'rule_class',
  'severity',
  'confidence',
  'source_mode',
  'conditions',
];
const MITRE_RE = /^T\d{4}(\.\d{3})?$/;

export const FINDINGS_CSV_COLUMNS = [
  'finding_id',
  'rule_id',
  'title',
  'severity',
  'confidence',
  'source_mode',
  'source_computer',
  'source_file',
  'source_sha256',
  'event_id',
  'record_id',
  'detected_at',
  'mitre_tactic',
  'mitre_technique_id',
  'mitre_technique_name',
  'status',
];

function coerceNumeric(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null;
  const num = Number(value);
  return Number.isFinite(num) ? num : null;
}

export function resolveFieldValue(event: Record<string, unknown>, fieldPath: string): unknown {
  const dotIdx = fieldPath.indexOf('.');
  if (dotIdx === -1) {
    return event[fieldPath] ?? null;
  }
  const topKey = fieldPath.slice(0, dotIdx);
  const subKey = fieldPath.slice(dotIdx + 1);
  const top = event[topKey];
  if (top && typeof top === 'object' && !Array.isArray(top)) {
    return (top as Record<string, unknown>)[subKey] ?? null;
  }
  return null;
}

export function matchConditionPair(
  eventField: unknown,
  operator: string,
  target: unknown,
): boolean {
  if (!VALID_OPERATORS.has(operator)) {
    throw new Error(
      `Unsupported operator ${JSON.stringify(operator)}. Supported: ${[...VALID_OPERATORS].sort().join(', ')}`,
    );
  }

  if (operator === '==') {
    if (typeof target === 'string') {
      return eventField !== null && eventField !== undefined ? String(eventField) === target : false;
    }
    return eventField === target;
  }

  if (operator === '!=') {
    if (typeof target === 'string') {
      return eventField !== null && eventField !== undefined ? String(eventField) !== target : true;
    }
    return eventField !== target;
  }

  if (operator === '>' || operator === '<' || operator === '>=' || operator === '<=') {
    const lhs = coerceNumeric(eventField);
    const rhs = coerceNumeric(target);
    if (lhs === null || rhs === null) return false;
    if (operator === '>') return lhs > rhs;
    if (operator === '<') return lhs < rhs;
    if (operator === '>=') return lhs >= rhs;
    return lhs <= rhs;
  }

  if (eventField === null || eventField === undefined) return false;
  const lhsStr = String(eventField).toLowerCase();
  const rhsStr = String(target).toLowerCase();

  if (operator === 'contains') return lhsStr.includes(rhsStr);
  if (operator === 'startswith') return lhsStr.startsWith(rhsStr);
  if (operator === 'endswith') return lhsStr.endsWith(rhsStr);

  throw new Error(`Unhandled operator: ${operator}`);
}

export function evaluateConditionNode(
  event: Record<string, unknown>,
  node: unknown,
): { matched: boolean; matchedFields: string[] } {
  if (!node || typeof node !== 'object' || Array.isArray(node)) {
    return { matched: false, matchedFields: [] };
  }
  const obj = node as Record<string, unknown>;

  if ('and' in obj && Array.isArray(obj.and)) {
    const allMatchedFields: string[] = [];
    for (const child of obj.and) {
      const res = evaluateConditionNode(event, child);
      if (!res.matched) return { matched: false, matchedFields: [] };
      allMatchedFields.push(...res.matchedFields);
    }
    return { matched: true, matchedFields: allMatchedFields };
  }

  if ('or' in obj && Array.isArray(obj.or)) {
    for (const child of obj.or) {
      const res = evaluateConditionNode(event, child);
      if (res.matched) return { matched: true, matchedFields: res.matchedFields };
    }
    return { matched: false, matchedFields: [] };
  }

  if ('field' in obj && 'operator' in obj && 'value' in obj) {
    const field = String(obj.field);
    const op = String(obj.operator);
    const val = obj.value;
    const eventVal = resolveFieldValue(event, field);
    const matched = matchConditionPair(eventVal, op, val);
    return { matched, matchedFields: matched ? [field] : [] };
  }

  return { matched: false, matchedFields: [] };
}

function parseEventTimestamp(event: NormalizedEvent): Date | null {
  for (const key of ['timestamp_utc', 'timestamp'] as const) {
    const raw = event[key];
    if (!raw) continue;
    const parsed = new Date(raw);
    if (!Number.isNaN(parsed.getTime())) {
      return parsed;
    }
  }
  return null;
}

// Ordered by event time, independent of input order. A success closes its failure streak.
function thresholdMatches(rule: DetectionRule, events: NormalizedEvent[]): Set<NormalizedEvent> {
  const th = rule.threshold!;
  const groups = new Map<string, { event: NormalizedEvent; time: number }[]>();
  for (const event of events) {
    const time = event.timestamp_utc ? Date.parse(event.timestamp_utc) : NaN;
    const keys = th.group_by.map(field =>
      String(resolveFieldValue(event as unknown as Record<string, unknown>, field) ?? '').trim());
    if (!Number.isFinite(time) || keys.some(k => !k || k === '-')) continue;
    if (rule.id === 'win-sec-0001' || rule.id === 'win-sec-0002') {
      keys.push(String(event.event_data.TargetDomainName || '<unspecified>'));
      keys.forEach((value, i) => { keys[i] = value.toLowerCase(); });
    }
    const key = JSON.stringify(keys);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push({ event, time });
  }
  const hits = new Set<NormalizedEvent>();
  for (const group of groups.values()) {
    group.sort((a,b) => a.time - b.time || (a.event.event_id ?? '').localeCompare(b.event.event_id ?? ''));
    let left = 0;
    for (let i = 0; i < group.length; i++) {
      const { event, time } = group[i];
      while (left < i && time - group[left].time > th.time_window_minutes * 60000) left++;
      if (rule.id === 'win-sec-0002') {
        if (event.event_id !== '4624') continue;
        if (i - left >= th.count - 1) hits.add(event);
        left = i + 1;
      } else if (i - left + 1 >= th.count) {
        if (rule.id === 'win-sec-0001') hits.add(event);
        else for (let j = left; j <= i; j++) hits.add(group[j].event);
      }
    }
  }
  return hits;
}

function makeFindingId(
  ruleId: string,
  sourceFile: string,
  sourceSha256: string,
  recordId: string,
): string {
  const raw = `${ruleId}|${sourceFile}|${sourceSha256}|${recordId}`;
  const digest = crypto.createHash('sha256').update(raw).digest('hex').slice(0, 16);
  return `finding.${ruleId}.${digest}`;
}

// Correlation context stays in memory; keep the exported finding contract unchanged.
export const entityKeys = new WeakMap<DetectionFinding, {
  user: string | null; process: string | null; session: string | null;
}>();

function buildFinding(
  rule: DetectionRule,
  event: NormalizedEvent,
  matchedFields: string[],
): DetectionFinding {
  const sourceFile = String(event.source_file || '<unknown>');
  const sourceSha256 = String(event.source_sha256 || '<unknown>');
  const eventId = String(event.event_id ?? '<unknown>');
  const recordId = String(event.record_id ?? '<unknown>');
  const computer = event.computer ?? null;
  const eventTs = parseEventTimestamp(event) ?? new Date();
  const detectedAt = eventTs.toISOString();
  const nowIso = new Date().toISOString();

  const finding: DetectionFinding = {
    id: makeFindingId(rule.id, sourceFile, sourceSha256, event.record_id || serializeDeterministic(event)),
    rule_id: rule.id,
    title: rule.title,
    description: rule.description,
    severity: rule.severity,
    confidence: rule.confidence,
    source_mode: rule.source_mode,
    source_computer: computer,
    evidence: {
      source_file: sourceFile,
      source_sha256: sourceSha256,
      record_ids: [recordId],
      event_ids: [eventId],
      matched_fields: matchedFields.length > 0 ? matchedFields : ['<no_field>'],
      detected_at: detectedAt,
      detection_timestamp: nowIso,
    },
    mitre: rule.mitre,
    detected_at: detectedAt,
    first_seen: detectedAt,
    last_seen: detectedAt,
    event_references: [
      {
        event_id: eventId,
        record_id: recordId,
        source_file: sourceFile,
        source_sha256: sourceSha256,
        contributing_fields: matchedFields,
      },
    ],
    status: 'active',
    validation_errors: [],
    warnings: event.timestamp_utc ? [] : ['Missing event time'],
  };
  const data = event.event_data;
  const host = computer?.trim().toLowerCase();
  const session = data.TargetLogonId || data.SubjectLogonId;
  const user = event.user_sid && event.user_sid !== 'S-1-0-0'
    ? event.user_sid : event.user_name && event.user_name !== '-'
    ? JSON.stringify([event.domain, event.user_name]).toLowerCase() : null;
  const scoped = (value: unknown) => host && host !== '-' && host !== 'unknown' &&
    typeof value === 'string' && !['', '-', '0', '0x0'].includes(value.trim().toLowerCase())
    ? JSON.stringify([host, value.trim().toLowerCase()]) : null;
  entityKeys.set(finding, { user: scoped(user), process: scoped(event.process_id), session: scoped(session) });
  return finding;
}

// Validate and deduplicate once per batch. Do not cache across calls:
// callers can change records between investigations.
function prepareEvents(events: NormalizedEvent[]) {
  const unique: NormalizedEvent[] = [];
  const errors: string[] = [];
  const seen = new Set<string>();
  for (const event of events) {
    if (!validateNormalizedEvent(event).valid) {
      errors.push('Invalid normalized event');
      continue;
    }
    const identity = JSON.stringify([event.source_file, event.source_sha256, event.record_id || serializeDeterministic(event)]);
    if (seen.has(identity)) continue;
    seen.add(identity);
    unique.push(event);
  }
  return { unique, errors };
}

export function evaluateRule(
  rule: DetectionRule,
  events: NormalizedEvent[],
): DetectionExecutionResult {
  return evaluatePrepared(rule, prepareEvents(events));
}

function evaluatePrepared(
  rule: DetectionRule,
  batch: ReturnType<typeof prepareEvents>,
): DetectionExecutionResult {
  const tStart = performance.now();
  const findings: DetectionFinding[] = [];
  const errors = [...batch.errors];
  const warnings: string[] = [];
  let eventsEvaluated = 0;

  if (!rule.is_active) {
    return {
      rule_id: rule.id,
      rule_title: rule.title,
      events_evaluated: 0,
      events_processed: 0,
      execution_time_seconds: 0,
      findings: [],
      errors: ['Rule is inactive; skipped'],
      warnings: [],
      finished_at: new Date().toISOString(),
    };
  }

  const matchedEvents: Array<{ event: NormalizedEvent; matchedFields: string[] }> = [];

  for (const event of batch.unique) {
    eventsEvaluated += 1;
    try {
      const { matched, matchedFields } = evaluateConditionNode(
        event as unknown as Record<string, unknown>,
        rule.conditions,
      );
      if (matched) {
        matchedEvents.push({ event, matchedFields });
      }
    } catch (err) {
      errors.push(
        `Operator error evaluating event ${event.record_id ?? 'unknown'}: ${(err as Error).message}`,
      );
    }
  }

  if (rule.threshold) {
    const hits = thresholdMatches(rule, matchedEvents.map((m) => m.event));
    for (const { event, matchedFields } of matchedEvents) {
      try {
        if (hits.has(event)) {
          findings.push(buildFinding(rule, event, matchedFields));
        }
      } catch (err) {
        errors.push(
          `Threshold check error for event ${event.record_id ?? 'unknown'}: ${(err as Error).message}`,
        );
      }
    }
  } else {
    for (const { event, matchedFields } of matchedEvents) {
      findings.push(buildFinding(rule, event, matchedFields));
    }
  }

  const tEnd = performance.now();
  return {
    rule_id: rule.id,
    rule_title: rule.title,
    events_evaluated: eventsEvaluated,
    events_processed: eventsEvaluated,
    execution_time_seconds: (tEnd - tStart) / 1000,
    findings,
    errors,
    warnings,
    finished_at: new Date().toISOString(),
  };
}

function validateRuleDict(raw: Record<string, unknown>): string[] {
  const errors: string[] = [];
  for (const key of REQUIRED_RULE_KEYS) {
    if (!(key in raw)) {
      errors.push(`Missing required key: ${key}`);
    }
  }
  if (typeof raw.severity === 'string' && !VALID_SEVERITIES.has(raw.severity)) {
    errors.push(`Invalid severity ${raw.severity}`);
  }
  if (typeof raw.confidence === 'string' && !VALID_CONFIDENCES.has(raw.confidence)) {
    errors.push(`Invalid confidence ${raw.confidence}`);
  }
  if (typeof raw.source_mode === 'string' && !VALID_SOURCE_MODES.has(raw.source_mode)) {
    errors.push(`Invalid source_mode ${raw.source_mode}`);
  }
  if (typeof raw.id !== 'string' || !raw.id || raw.id.includes(' ')) {
    errors.push('Rule id must be a non-empty string without spaces');
  }
  if (raw.mitre && typeof raw.mitre === 'object') {
    const tid = (raw.mitre as Record<string, unknown>).technique_id;
    if (tid !== undefined && tid !== null && !MITRE_RE.test(String(tid))) {
      errors.push(`Invalid MITRE technique_id ${String(tid)}`);
    }
  }
  return errors;
}

export function loadDetectionRules(
  rulesDir = path.resolve(process.cwd(), 'configs', 'rules'),
): DetectionRule[] {
  if (!fs.existsSync(rulesDir)) return [];

  const entries = fs.readdirSync(rulesDir).sort();
  if(entries.length>1024)throw Error('Rule directory limit exceeded');
  const rules: DetectionRule[] = [];

  for (const entry of entries) {
    const ext = path.extname(entry).toLowerCase();
    if (ext !== '.yaml' && ext !== '.yml' && ext !== '.json') continue;

    const fullPath = path.join(rulesDir, entry);
    try {
      const info=fs.lstatSync(fullPath);if(!info.isFile()||info.size>1024*1024)continue;
      const text = fs.readFileSync(fullPath, 'utf-8');
      const raw = (ext === '.json' ? JSON.parse(text) : loadYaml(text)) as Record<
        string,
        unknown
      >;
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
      boundedRule(raw);

      const errors = validateRuleDict(raw);
      if (errors.length > 0) continue;

      const metaRaw = (raw.metadata as Record<string, unknown> | undefined) ?? {};
      const mitreRaw = raw.mitre as Record<string, unknown> | undefined;
      const thRaw = raw.threshold as Record<string, unknown> | undefined;

      const mitre: MITREMapping | null = mitreRaw
        ? {
            tactic: (mitreRaw.tactic as string) ?? null,
            technique_id: (mitreRaw.technique_id as string) ?? null,
            technique_name: (mitreRaw.technique_name as string) ?? null,
            sub_technique_id: (mitreRaw.sub_technique_id as string) ?? null,
            source: (mitreRaw.source as string) ?? 'Phase 2 rule library',
            mapped_at: new Date().toISOString(),
          }
        : null;

      const threshold: ThresholdConfig | null = thRaw
        ? {
            count: Number(thRaw.count),
            time_window_minutes: Number(thRaw.time_window_minutes),
            group_by: Array.isArray(thRaw.group_by) ? thRaw.group_by.map(String) : [],
          }
        : null;

      rules.push({
        id: String(raw.id),
        title: String(raw.title),
        description: String(raw.description).trim(),
        rule_class: String(raw.rule_class || 'general'),
        severity: raw.severity as Severity,
        confidence: raw.confidence as Confidence,
        source_mode: (raw.source_mode as SourceMode) || 'offline_evtx',
        rule_metadata: {
          name: String(metaRaw.name || raw.title),
          description: String(metaRaw.description || raw.description).trim(),
          author: String(metaRaw.author || raw.author || 'unknown'),
          version: String(metaRaw.version || '1.0.0'),
          severity: raw.severity as Severity,
          confidence: raw.confidence as Confidence,
          tags: Array.isArray(metaRaw.tags) ? metaRaw.tags.map(String) : [],
          references: Array.isArray(metaRaw.references) ? metaRaw.references.map(String) : [],
          log_source: (metaRaw.log_source as string) ?? null,
          event_id: Array.isArray(metaRaw.event_id) ? metaRaw.event_id.map(Number) : null,
        },
        conditions: raw.conditions as ConditionNode,
        mitre,
        references: Array.isArray(raw.references)
          ? raw.references.map(String)
          : Array.isArray(metaRaw.references)
            ? metaRaw.references.map(String)
            : [],
        threshold,
        is_active: raw.is_active !== false,
      });
    } catch {
      continue;
    }
  }

  return rules;
}

export function runDetectionEngine(
  events: NormalizedEvent[],
  rules: DetectionRule[],
): {
  results: DetectionExecutionResult[];
  findings: DetectionFinding[];
  severitySummary: Record<string, number>;
  elapsedSeconds: number;
} {
  const tStart = performance.now();
  const batch = prepareEvents(events);
  const results = rules.map((rule) => evaluatePrepared(rule, batch));
  const findings = [...new Map(results.flatMap(r => r.findings).map(f => [f.id, f])).values()];

  const severitySummary: Record<string, number> = {};
  for (const f of findings) {
    severitySummary[f.severity] = (severitySummary[f.severity] ?? 0) + 1;
  }

  return {
    results,
    findings,
    severitySummary,
    elapsedSeconds: Number(((performance.now() - tStart) / 1000).toFixed(4)),
  };
}

function escapeCsvCell(value: unknown): string {
  const str = spreadsheetCell(value);
  if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes('\r')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportFindingsToJsonl(findings: DetectionFinding[]): string {
  return findings.map((f) => JSON.stringify(f)).join('\n') + (findings.length ? '\n' : '');
}

export function exportFindingsToCsv(findings: DetectionFinding[]): string {
  const header = FINDINGS_CSV_COLUMNS.join(',');
  const rows = findings.map((f) => {
    const ev = f.evidence;
    const cols = [
      f.id,
      f.rule_id,
      f.title,
      f.severity,
      f.confidence,
      f.source_mode,
      f.source_computer ?? '',
      ev?.source_file ?? '',
      ev?.source_sha256 ?? '',
      ev?.event_ids?.join('; ') ?? '',
      ev?.record_ids?.join('; ') ?? '',
      f.detected_at ?? '',
      f.mitre?.tactic ?? '',
      f.mitre?.technique_id ?? '',
      f.mitre?.technique_name ?? '',
      f.status,
    ];
    return cols.map(escapeCsvCell).join(',');
  });
  return [header, ...rows].join('\n') + '\n';
}

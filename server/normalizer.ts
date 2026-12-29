import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { XMLParser } from 'fast-xml-parser';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import type { NormalizedEvent } from './types.ts';

const AUTH_EVENT_IDS = new Set([
  4624, 4625, 4634, 4647, 4648, 4649, 4776, 4778, 4779,
]);

const TIMESTAMP_RE =
  /^(?<date>\d{4}-\d{2}-\d{2})[Tt ](?<time>\d{2}:\d{2}:\d{2})(?<fraction>\.\d+)?(?<tz>Z|z|[+-]\d{2}:?\d{2}|[+-]\d{2})?$/;

export class NormalizationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NormalizationError';
  }
}

export class SchemaValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SchemaValidationError';
  }
}

const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  textNodeName: '#text',
  removeNSPrefix: true,
  trimValues: false,
  parseTagValue: false,
  parseAttributeValue: false,
  preserveOrder: true,
});

const SCHEMA_PATH = path.resolve(process.cwd(), 'schemas', 'normalized_event.schema.json');

let cachedValidator: ReturnType<Ajv2020['compile']> | null = null;

export function loadNormalizedSchema(): Record<string, unknown> {
  const raw = fs.readFileSync(SCHEMA_PATH, 'utf-8');
  return JSON.parse(raw) as Record<string, unknown>;
}

function getValidator() {
  if (!cachedValidator) {
    const ajv = new Ajv2020({ allErrors: true, strict: false });
    addFormats(ajv);
    cachedValidator = ajv.compile(loadNormalizedSchema());
  }
  return cachedValidator;
}

export function computeSha256(content: string | Buffer): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

function cleanText(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function addDataValue(
  target: Record<string, string | string[]>,
  name: string,
  value: string,
): void {
  if (!(name in target)) {
    target[name] = value;
    return;
  }
  const previous = target[name];
  if (Array.isArray(previous)) {
    previous.push(value);
  } else {
    target[name] = [previous, value];
  }
}

function addNestedDataValue(
  target: Record<string, unknown>,
  name: string,
  value: unknown,
): void {
  if (!(name in target)) {
    target[name] = value;
    return;
  }
  const previous = target[name];
  if (Array.isArray(previous)) {
    previous.push(value);
  } else {
    target[name] = [previous, value];
  }
}

type OrderedNode = Record<string, unknown>;

function getTagName(node: OrderedNode): string | null {
  for (const k of Object.keys(node)) {
    if (k !== ':@' && k !== '#text') return k;
  }
  return null;
}

function getAttrs(node: OrderedNode): Record<string, string> {
  const raw = node[':@'] as Record<string, unknown> | undefined;
  if (!raw) return {};
  const attrs: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    const cleanKey = k.startsWith('@_') ? k.slice(2) : k;
    attrs[cleanKey] = String(v ?? '');
  }
  return attrs;
}

function getChildren(node: OrderedNode, tagName: string): OrderedNode[] {
  const val = node[tagName];
  return Array.isArray(val) ? (val as OrderedNode[]) : [];
}

function getTextFromChildren(children: OrderedNode[]): string {
  let out = '';
  for (const child of children) {
    if (typeof child['#text'] === 'string') {
      out += child['#text'];
    }
  }
  return out;
}

function findChildNode(children: OrderedNode[], tagName: string): OrderedNode | null {
  for (const child of children) {
    if (tagName in child) return child;
  }
  return null;
}

function findAllChildNodes(children: OrderedNode[], tagName: string): OrderedNode[] {
  return children.filter((child) => tagName in child);
}

function orderedElementToValue(children: OrderedNode[]): unknown {
  const elementChildren = children.filter((c) => getTagName(c) !== null);
  if (elementChildren.length === 0) {
    return getTextFromChildren(children);
  }
  const obj: Record<string, unknown> = {};
  for (const child of elementChildren) {
    const name = getTagName(child);
    if (!name) continue;
    const childNodes = getChildren(child, name);
    addNestedDataValue(obj, name, orderedElementToValue(childNodes));
  }
  return obj;
}

export function normalizeTimestamp(value: unknown): [string | null, string | null] {
  if (value === null || value === undefined) return [null, null];
  if (typeof value !== 'string') {
    throw new NormalizationError(`Timestamp must be a string, got ${typeof value}`);
  }
  if (value === '') return [null, null];

  const match = TIMESTAMP_RE.exec(value);
  if (!match || !match.groups) {
    throw new NormalizationError(`Invalid timestamp: ${JSON.stringify(value)}`);
  }

  const { date, time, fraction = '', tz } = match.groups;
  if (!tz) {
    return [value, null];
  }

  const tzNorm = tz.replace('z', 'Z');
  let offset: string;
  if (tzNorm === 'Z') {
    offset = '+00:00';
  } else if (tzNorm.length === 3) {
    offset = `${tzNorm}:00`;
  } else {
    const compact = tzNorm.replace(':', '');
    offset = `${compact.slice(0, 3)}:${compact.slice(3)}`;
  }

  const base = `${date}T${time}${offset}`;
  const parsed = new Date(base);
  if (Number.isNaN(parsed.getTime())) {
    throw new NormalizationError(`Invalid timestamp: ${JSON.stringify(value)}`);
  }

  const isoUtc = parsed.toISOString().slice(0, 19);
  return [value, `${isoUtc}${fraction}Z`];
}

function pick(data: Record<string, string | string[]>, ...names: string[]): string | null {
  for (const name of names) {
    const val = data[name];
    const cleaned = cleanText(val);
    if (cleaned !== null) return cleaned;
  }
  return null;
}

function processNameFromPath(procPath: string | null): string | null {
  if (procPath === null) return null;
  const candidate = procPath.trim().replace(/^"+|"+$/g, '');
  if (!candidate) return null;
  const parts = candidate.split(/[\\/]/);
  return parts[parts.length - 1] || null;
}

function normalizeIdentityAndProcess(
  eventId: string | null,
  eventData: Record<string, string | string[]>,
  securityUserSid: string | null,
) {
  const eventNumber = eventId !== null && /^\d+$/.test(eventId) ? Number(eventId) : null;

  let processPath: string | null = null;
  let processName: string | null = null;
  let processId: string | null = null;
  let parentProcessId: string | null = null;
  let commandLine: string | null = null;
  let userSid: string | null = null;
  let userName: string | null = null;
  let domain: string | null = null;

  if (eventNumber === 4688) {
    processPath = pick(eventData, 'NewProcessName', 'ProcessPath', 'Image');
    processId = pick(eventData, 'NewProcessId');
    parentProcessId = pick(eventData, 'ParentProcessId', 'ProcessId');
    commandLine = pick(eventData, 'CommandLine', 'ProcessCommandLine');
    userSid = pick(eventData, 'SubjectUserSid', 'TargetUserSid') ?? securityUserSid;
    userName = pick(eventData, 'SubjectUserName', 'TargetUserName');
    domain = pick(eventData, 'SubjectDomainName', 'TargetDomainName');
  } else {
    processPath = pick(eventData, 'ProcessPath', 'Image', 'NewProcessName');
    processName = pick(eventData, 'ProcessName', 'ImageName');
    processId = pick(eventData, 'NewProcessId', 'ProcessId');
    parentProcessId = pick(eventData, 'ParentProcessId');
    commandLine = pick(eventData, 'CommandLine', 'ProcessCommandLine');

    if (eventNumber !== null && AUTH_EVENT_IDS.has(eventNumber)) {
      userSid = pick(eventData, 'TargetUserSid', 'SubjectUserSid', 'UserSid') ?? securityUserSid;
      userName = pick(eventData, 'TargetUserName', 'SubjectUserName', 'UserName');
      domain = pick(eventData, 'TargetDomainName', 'SubjectDomainName', 'DomainName');
    } else {
      userSid = pick(eventData, 'SubjectUserSid', 'TargetUserSid', 'UserSid') ?? securityUserSid;
      userName = pick(eventData, 'SubjectUserName', 'TargetUserName', 'UserName');
      domain = pick(eventData, 'SubjectDomainName', 'TargetDomainName', 'DomainName');
    }
  }

  if (processName === null) {
    processName = processNameFromPath(processPath);
  }

  return {
    user_sid: userSid,
    user_name: userName,
    domain,
    process_name: processName,
    process_path: processPath,
    process_id: processId,
    parent_process_id: parentProcessId,
    command_line: commandLine,
  };
}

function normalizeEventNode(
  eventNode: OrderedNode,
  sourceFile: string,
  sourceSha256: string,
): NormalizedEvent {
  const eventChildren = getChildren(eventNode, 'Event');
  const systemNode = findChildNode(eventChildren, 'System');
  if (!systemNode) {
    throw new NormalizationError('Event XML has no System element');
  }
  const systemChildren = getChildren(systemNode, 'System');

  const systemText = (tag: string): string | null => {
    const child = findChildNode(systemChildren, tag);
    if (!child) return null;
    return cleanText(getTextFromChildren(getChildren(child, tag)));
  };

  const providerNode = findChildNode(systemChildren, 'Provider');
  const createdNode = findChildNode(systemChildren, 'TimeCreated');
  const securityNode = findChildNode(systemChildren, 'Security');

  const timestampRaw = createdNode ? getAttrs(createdNode).SystemTime ?? null : null;
  const [timestamp, timestamp_utc] = normalizeTimestamp(timestampRaw);

  const eventData: Record<string, string | string[]> = {};
  const dataRoot = findChildNode(eventChildren, 'EventData');
  if (dataRoot) {
    const dataItems = findAllChildNodes(getChildren(dataRoot, 'EventData'), 'Data');
    for (const item of dataItems) {
      const attrs = getAttrs(item);
      const name = attrs.Name || `Data${Object.keys(eventData).length}`;
      const textVal = getTextFromChildren(getChildren(item, 'Data'));
      addDataValue(eventData, name, textVal);
    }
  }

  let userData: Record<string, unknown> | null = null;
  const userDataRoot = findChildNode(eventChildren, 'UserData');
  if (userDataRoot) {
    const extracted = orderedElementToValue(getChildren(userDataRoot, 'UserData'));
    if (extracted && typeof extracted === 'object' && !Array.isArray(extracted) && Object.keys(extracted).length > 0) {
      userData = extracted as Record<string, unknown>;
    }
  }

  const eventId = systemText('EventID');
  const recordId = systemText('EventRecordID');
  const provider = providerNode ? cleanText(getAttrs(providerNode).Name) : null;
  const channel = systemText('Channel');
  const computer = systemText('Computer');
  const securityUserSid = securityNode ? cleanText(getAttrs(securityNode).UserID) : null;

  const identity = normalizeIdentityAndProcess(eventId, eventData, securityUserSid);

  return {
    event_id: eventId,
    record_id: recordId,
    timestamp,
    timestamp_utc,
    provider,
    channel,
    computer,
    host: computer ? computer.toLowerCase() : null,
    user_sid: identity.user_sid,
    user_name: identity.user_name,
    domain: identity.domain,
    process_name: identity.process_name,
    process_path: identity.process_path,
    process_id: identity.process_id,
    parent_process_id: identity.parent_process_id,
    command_line: identity.command_line,
    event_data: eventData,
    user_data: userData,
    source_file: sourceFile,
    source_sha256: sourceSha256,
  };
}

export function normalizeEventXml(
  xmlText: string,
  sourceFile: string,
  sourceSha256: string,
): NormalizedEvent[] {
  if (typeof xmlText !== 'string' || !xmlText.trim()) {
    throw new NormalizationError('Event XML must be a non-empty string');
  }
  if (!sourceFile) {
    throw new NormalizationError('source_file must be a non-empty string');
  }
  if (!sourceSha256) {
    throw new NormalizationError('source_sha256 must be a non-empty string');
  }

  // Wrap multiple concatenated <Event> fragments if there is no single root wrapper
  const trimmed = xmlText.trim();
  let parsed: OrderedNode[];
  try {
    // Try parsing directly first; if multiple root <Event> elements exist, wrap in <Events>
    const eventMatches = trimmed.match(/<Event[\s>]/g);
    const hasEventsRoot = /<Events[\s>]/i.test(trimmed);
    const toParse =
      !hasEventsRoot && eventMatches && eventMatches.length > 1
        ? `<Events>${trimmed.replace(/<\?xml[^?]*\?>/g, '')}</Events>`
        : trimmed;
    parsed = xmlParser.parse(toParse, true) as OrderedNode[];
  } catch (err) {
    throw new NormalizationError(`Invalid event XML: ${(err as Error).message}`);
  }

  const eventNodes: OrderedNode[] = [];
  for (const node of parsed) {
    if ('Event' in node) {
      eventNodes.push(node);
    } else if ('Events' in node) {
      const children = getChildren(node, 'Events');
      for (const child of children) {
        if ('Event' in child) eventNodes.push(child);
      }
    }
  }

  if (eventNodes.length === 0) {
    throw new NormalizationError('No <Event> elements found in XML input');
  }

  return eventNodes.map((node) => normalizeEventNode(node, sourceFile, sourceSha256));
}

export function validateNormalizedEvent(event: NormalizedEvent): {
  valid: boolean;
  errors: string[];
} {
  const validate = getValidator();
  const valid = Boolean(validate(event));
  if (valid && !event.source_file.trim()) {
    return { valid: false, errors: ['source_file: blank provenance'] };
  }
  if (valid) {
    return { valid: true, errors: [] };
  }
  const errors = (validate.errors ?? []).map((err) => {
    const loc = err.instancePath ? err.instancePath.slice(1) : '$';
    return `${loc}: ${err.message ?? 'validation error'}`;
  });
  return { valid: false, errors };
}

function sortKeysDeep(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortKeysDeep);
  }
  if (value !== null && typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = sortKeysDeep((value as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return value;
}

export function serializeDeterministic(obj: unknown): string {
  return JSON.stringify(sortKeysDeep(obj));
}

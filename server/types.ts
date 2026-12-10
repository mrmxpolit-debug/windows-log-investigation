export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';
export type Confidence = 'definite' | 'likely' | 'possible' | 'unlikely';
export type SourceMode = 'offline_evtx' | 'live_windows_event';
export type DetectionStatus = 'active' | 'resolved' | 'false_positive';

export type ConditionOperator =
  | '=='
  | '!='
  | '>'
  | '<'
  | '>='
  | '<='
  | 'contains'
  | 'startswith'
  | 'endswith';

export interface NormalizedEvent {
  event_id: string | null;
  record_id: string | null;
  timestamp: string | null;
  timestamp_utc: string | null;
  provider: string | null;
  channel: string | null;
  computer: string | null;
  host: string | null;
  user_sid: string | null;
  user_name: string | null;
  domain: string | null;
  process_name: string | null;
  process_path: string | null;
  process_id: string | null;
  parent_process_id: string | null;
  command_line: string | null;
  event_data: Record<string, string | string[]>;
  user_data: Record<string, unknown> | null;
  source_file: string;
  source_sha256: string;
}

export interface MITREMapping {
  tactic: string | null;
  technique_id: string | null;
  technique_name: string | null;
  sub_technique_id: string | null;
  source: string | null;
  mapped_at: string | null;
}

export interface ThresholdConfig {
  count: number;
  time_window_minutes: number;
  group_by: string[];
}

export interface RuleMetadata {
  name: string;
  description: string;
  author: string;
  version: string;
  severity: Severity;
  confidence: Confidence;
  tags: string[];
  references: string[];
  log_source: string | null;
  event_id: number[] | null;
}

export type ConditionNode =
  | { and: ConditionNode[] }
  | { or: ConditionNode[] }
  | { field: string; operator: ConditionOperator; value: string | number | boolean };

export interface DetectionRule {
  id: string;
  title: string;
  description: string;
  rule_class: string;
  severity: Severity;
  confidence: Confidence;
  source_mode: SourceMode;
  rule_metadata: RuleMetadata;
  conditions: ConditionNode;
  mitre: MITREMapping | null;
  references: string[];
  threshold: ThresholdConfig | null;
  is_active: boolean;
}

export interface EvidenceReference {
  source_file: string;
  source_sha256: string;
  record_ids: string[];
  event_ids: string[];
  matched_fields: string[];
  detected_at: string;
  detection_timestamp: string | null;
}

export interface EventReference {
  event_id: string | null;
  record_id: string | null;
  source_file: string | null;
  source_sha256: string | null;
  contributing_fields: string[];
}

export interface DetectionFinding {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  source_mode: SourceMode;
  source_computer: string | null;
  evidence: EvidenceReference | null;
  mitre: MITREMapping | null;
  detected_at: string | null;
  first_seen: string | null;
  last_seen: string | null;
  event_references: EventReference[];
  status: DetectionStatus;
  validation_errors: string[];
  warnings: string[];
}

export interface DetectionExecutionResult {
  rule_id: string;
  rule_title: string;
  events_evaluated: number;
  events_processed: number;
  execution_time_seconds: number;
  findings: DetectionFinding[];
  errors: string[];
  warnings: string[];
  finished_at: string;
}

export type CorrelationStrategy =
  | 'shared_user'
  | 'shared_host'
  | 'process'
  | 'logon_session'
  | 'time_window'
  | 'cross_source'
  | 'configurable_rule_based';

export type CorrelationType =
  | 'sequential'
  | 'simultaneous'
  | 'hierarchical'
  | 'tactical'
  | 'aggregated';

export type CorrelationConfidence = 'definite' | 'likely' | 'possible' | 'unlikely';

export interface CorrelationExplanation {
  strategy: CorrelationStrategy;
  primary_key: string;
  primary_field: string;
  supporting_keys: string[];
  supporting_fields: string[];
  time_delta_seconds: number | null;
  mitre_tactic_progression: string[] | null;
  rule_ids: string[];
  evidence_record_ids: string[];
  evidence_source_files: string[];
  evidence_source_sha256s: string[];
}

export interface CorrelationMember {
  finding: DetectionFinding;
  role: 'initiator' | 'intermediate' | 'terminal' | 'supporting' | 'related';
  sequence_index: number;
  explanation: CorrelationExplanation;
}

export interface CorrelationRule {
  id: string;
  title: string;
  description: string;
  strategy: CorrelationStrategy;
  condition: ConditionNode;
  min_findings: number;
  max_time_window_minutes: number | null;
  required_tactics: string[];
  required_techniques: string[];
  severity: Severity;
  confidence: Confidence;
  is_active: boolean;
  author: string | null;
  created_at: string | null;
  version: string;
}

export interface CorrelationResult {
  id: string;
  correlation_type: CorrelationType;
  strategy: CorrelationStrategy;
  members: CorrelationMember[];
  primary_explanation: CorrelationExplanation;
  supporting_explanations: CorrelationExplanation[];
  first_seen: string;
  last_seen: string;
  duration_seconds: number;
  severity: Severity;
  confidence: CorrelationConfidence;
  tactics: string[];
  techniques: string[];
  source_modes: SourceMode[];
  source_computers: string[];
  source_files: string[];
  source_sha256s: string[];
  total_record_ids: number;
  triggered_by_rule_id: string | null;
  status: DetectionStatus;
  correlated_at: string;
  created_at: string;
  updated_at: string;
}

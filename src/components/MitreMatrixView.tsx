import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Grid3X3,
  Layers,
  Shield,
  ShieldAlert,
} from 'lucide-react';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export interface MatrixFinding {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: string;
  source_computer: string | null;
  detected_at: string | null;
  evidence: {
    source_file: string;
    source_sha256: string;
    record_ids: string[];
    event_ids: string[];
    matched_fields: string[];
  } | null;
  mitre: {
    tactic: string | null;
    technique_id: string | null;
    technique_name: string | null;
  } | null;
}

export interface MatrixRule {
  id: string;
  title: string;
  description: string;
  rule_class: string;
  severity: Severity;
  confidence: string;
  threshold: { count: number; time_window_minutes: number; group_by: string[] } | null;
  rule_metadata?: {
    event_id?: number[] | null;
    log_source?: string | null;
  };
  mitre: {
    tactic: string | null;
    technique_id: string | null;
    technique_name: string | null;
  } | null;
}

interface MitreMatrixViewProps {
  rules: MatrixRule[];
  findings: MatrixFinding[];
  onInspectFinding: (finding: MatrixFinding) => void;
}

interface EnterpriseTactic {
  id: string;
  name: string;
}

const ENTERPRISE_TACTICS: EnterpriseTactic[] = [
  { id: 'TA0043', name: 'Reconnaissance' },
  { id: 'TA0042', name: 'Resource Development' },
  { id: 'TA0001', name: 'Initial Access' },
  { id: 'TA0002', name: 'Execution' },
  { id: 'TA0003', name: 'Persistence' },
  { id: 'TA0004', name: 'Privilege Escalation' },
  { id: 'TA0005', name: 'Defense Evasion' },
  { id: 'TA0006', name: 'Credential Access' },
  { id: 'TA0007', name: 'Discovery' },
  { id: 'TA0008', name: 'Lateral Movement' },
  { id: 'TA0009', name: 'Collection' },
  { id: 'TA0011', name: 'Command and Control' },
  { id: 'TA0010', name: 'Exfiltration' },
  { id: 'TA0040', name: 'Impact' },
];

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  informational: 0,
};

const SEVERITY_CELL_STYLES: Record<Severity, string> = {
  critical: 'border-rose-500/60 bg-rose-500/15 hover:bg-rose-500/20 text-rose-100',
  high: 'border-amber-500/60 bg-amber-500/15 hover:bg-amber-500/20 text-amber-100',
  medium: 'border-sky-500/60 bg-sky-500/15 hover:bg-sky-500/20 text-sky-100',
  low: 'border-emerald-500/60 bg-emerald-500/15 hover:bg-emerald-500/20 text-emerald-100',
  informational: 'border-slate-600 bg-slate-800/70 hover:bg-slate-800 text-slate-200',
};

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  high: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  medium: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  low: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
  informational: 'bg-slate-700/50 text-slate-300 border-slate-600/50',
};

interface TechniqueCell {
  key: string;
  tactic: string;
  techniqueId: string;
  techniqueName: string;
  rules: MatrixRule[];
  findings: MatrixFinding[];
  highestSeverity: Severity | null;
}

export default function MitreMatrixView({
  rules,
  findings,
  onInspectFinding,
}: MitreMatrixViewProps) {
  const [showAllTactics, setShowAllTactics] = useState<boolean>(false);
  const [triggeredOnly, setTriggeredOnly] = useState<boolean>(false);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);

  const matrixData = useMemo(() => {
    const cellsByKey = new Map<string, TechniqueCell>();
    const knownTacticNames = new Set(ENTERPRISE_TACTICS.map((t) => t.name));
    const extraTactics: EnterpriseTactic[] = [];

    const ensureCell = (tactic: string, techniqueId: string, techniqueName: string) => {
      if (!knownTacticNames.has(tactic)) {
        knownTacticNames.add(tactic);
        extraTactics.push({ id: 'CUSTOM', name: tactic });
      }
      const key = `${tactic}::${techniqueId}`;
      let cell = cellsByKey.get(key);
      if (!cell) {
        cell = {
          key,
          tactic,
          techniqueId,
          techniqueName,
          rules: [],
          findings: [],
          highestSeverity: null,
        };
        cellsByKey.set(key, cell);
      } else if (
        cell.techniqueName === techniqueId &&
        techniqueName &&
        techniqueName !== techniqueId
      ) {
        cell.techniqueName = techniqueName;
      }
      return cell;
    };

    for (const rule of rules) {
      if (!rule.mitre?.tactic || !rule.mitre?.technique_id) continue;
      const cell = ensureCell(
        rule.mitre.tactic,
        rule.mitre.technique_id,
        rule.mitre.technique_name || rule.mitre.technique_id,
      );
      cell.rules.push(rule);
    }

    for (const f of findings) {
      if (!f.mitre?.tactic || !f.mitre?.technique_id) continue;
      const cell = ensureCell(
        f.mitre.tactic,
        f.mitre.technique_id,
        f.mitre.technique_name || f.mitre.technique_id,
      );
      cell.findings.push(f);
      if (
        !cell.highestSeverity ||
        SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[cell.highestSeverity]
      ) {
        cell.highestSeverity = f.severity;
      }
    }

    const allTactics = [...ENTERPRISE_TACTICS, ...extraTactics];
    const columns = allTactics.map((tactic) => {
      const cells = [...cellsByKey.values()]
        .filter((c) => c.tactic === tactic.name)
        .filter((c) => (!triggeredOnly ? true : c.findings.length > 0))
        .sort((a, b) => a.techniqueId.localeCompare(b.techniqueId));

      const totalFindings = cells.reduce((sum, c) => sum + c.findings.length, 0);
      const totalRules = cells.reduce((sum, c) => sum + c.rules.length, 0);
      const triggeredTechniques = cells.filter((c) => c.findings.length > 0).length;

      return {
        tactic,
        cells,
        totalFindings,
        totalRules,
        triggeredTechniques,
      };
    });

    const visibleColumns = showAllTactics
      ? columns
      : columns.filter((col) => col.totalRules > 0 || col.totalFindings > 0);

    const allCells = [...cellsByKey.values()];
    const coveredTacticsCount = columns.filter((c) => c.totalRules > 0).length;
    const hitTacticsCount = columns.filter((c) => c.totalFindings > 0).length;
    const triggeredTechCount = allCells.filter((c) => c.findings.length > 0).length;

    return {
      visibleColumns,
      allCells,
      coveredTacticsCount,
      hitTacticsCount,
      triggeredTechCount,
      totalTechniquesCount: allCells.length,
    };
  }, [rules, findings, showAllTactics, triggeredOnly]);

  const activeCell = useMemo(() => {
    if (selectedKey) {
      const found = matrixData.allCells.find((c) => c.key === selectedKey);
      if (found) return found;
    }
    return (
      matrixData.allCells.find((c) => c.findings.length > 0) ??
      matrixData.allCells[0] ??
      null
    );
  }, [matrixData.allCells, selectedKey]);

  return (
    <div className="space-y-5">
      {/* Coverage Summary & Controls */}
      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div>
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Active Tactics Hit
            </div>
            <div className="mt-0.5 text-xl font-semibold font-mono text-amber-300">
              {matrixData.hitTacticsCount}
              <span className="text-xs font-normal text-slate-400 ml-1">
                / {matrixData.coveredTacticsCount} covered
              </span>
            </div>
          </div>
          <div>
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Techniques Triggered
            </div>
            <div className="mt-0.5 text-xl font-semibold font-mono text-cyan-300">
              {matrixData.triggeredTechCount}
              <span className="text-xs font-normal text-slate-400 ml-1">
                / {matrixData.totalTechniquesCount} mapped
              </span>
            </div>
          </div>
          <div>
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Enterprise Coverage
            </div>
            <div className="mt-0.5 text-xl font-semibold font-mono text-slate-100">
              {Math.round((matrixData.coveredTacticsCount / ENTERPRISE_TACTICS.length) * 100)}%
              <span className="text-xs font-normal text-slate-400 ml-1">
                ({matrixData.coveredTacticsCount}/14 tactics)
              </span>
            </div>
          </div>
          <div>
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Mapped Findings
            </div>
            <div className="mt-0.5 text-xl font-semibold font-mono text-rose-300">
              {findings.filter((f) => Boolean(f.mitre?.technique_id)).length}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button
            type="button"
            onClick={() => setShowAllTactics((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded border font-medium transition ${
              showAllTactics
                ? 'border-cyan-500/60 bg-cyan-500/15 text-cyan-200'
                : 'border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            <Grid3X3 className="w-3.5 h-3.5" />
            {showAllTactics ? 'Showing All 14 Tactics' : 'Show All 14 Enterprise Tactics'}
          </button>

          <button
            type="button"
            onClick={() => setTriggeredOnly((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded border font-medium transition ${
              triggeredOnly
                ? 'border-amber-500/60 bg-amber-500/15 text-amber-200'
                : 'border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700'
            }`}
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            {triggeredOnly ? 'Triggered Only' : 'All Mapped Techniques'}
          </button>
        </div>
      </div>

      {/* Legend */}
      <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400 px-1">
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-sm bg-rose-500/70 border border-rose-400" />
          Critical Finding
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-sm bg-amber-500/70 border border-amber-400" />
          High Finding
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-sm bg-sky-500/70 border border-sky-400" />
          Medium Finding
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500/70 border border-emerald-400" />
          Low Finding
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-sm bg-slate-800 border border-slate-700" />
          Rule Coverage (0 Findings)
        </span>
      </div>

      {/* Matrix Grid */}
      <div className="overflow-x-auto pb-2">
        <div
          className="grid gap-3 min-w-max"
          style={{
            gridTemplateColumns: `repeat(${Math.max(matrixData.visibleColumns.length, 1)}, minmax(215px, 235px))`,
          }}
        >
          {matrixData.visibleColumns.map((col) => {
            const hasHits = col.totalFindings > 0;
            const hasRules = col.totalRules > 0;
            return (
              <div
                key={col.tactic.name}
                className={`rounded-lg border flex flex-col ${
                  hasHits
                    ? 'border-amber-500/40 bg-slate-900/90'
                    : hasRules
                      ? 'border-slate-800 bg-slate-900/60'
                      : 'border-slate-800/60 bg-slate-950/60 opacity-75'
                }`}
              >
                {/* Tactic Column Header */}
                <div className="p-3 border-b border-slate-800 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] text-cyan-400">
                      {col.tactic.id}
                    </span>
                    {col.totalFindings > 0 ? (
                      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30">
                        {col.totalFindings} hit{col.totalFindings > 1 ? 's' : ''}
                      </span>
                    ) : col.totalRules > 0 ? (
                      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                        {col.totalRules} rule{col.totalRules > 1 ? 's' : ''}
                      </span>
                    ) : (
                      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-900 text-slate-500 border border-slate-800">
                        No rules
                      </span>
                    )}
                  </div>
                  <div className="text-xs font-semibold text-slate-100 leading-tight">
                    {col.tactic.name}
                  </div>
                </div>

                {/* Technique Cells */}
                <div className="p-2.5 space-y-2 flex-1">
                  {col.cells.length === 0 ? (
                    <div className="rounded border border-dashed border-slate-800 p-3 text-center text-[11px] text-slate-500">
                      {hasRules ? 'No findings triggered' : 'Coverage gap'}
                    </div>
                  ) : (
                    col.cells.map((cell) => {
                      const isSelected = activeCell?.key === cell.key;
                      const style = cell.highestSeverity
                        ? SEVERITY_CELL_STYLES[cell.highestSeverity]
                        : 'border-slate-800 bg-slate-950/70 hover:border-slate-700 text-slate-300';
                      return (
                        <button
                          key={cell.key}
                          type="button"
                          onClick={() => setSelectedKey(cell.key)}
                          className={`w-full text-left rounded-md border p-2.5 transition ${style} ${
                            isSelected ? 'ring-2 ring-cyan-400/70' : ''
                          }`}
                        >
                          <div className="flex items-center justify-between gap-1.5">
                            <span className="font-mono text-[11px] font-semibold">
                              {cell.techniqueId}
                            </span>
                            {cell.findings.length > 0 ? (
                              <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-950/60 border border-current/30">
                                {cell.findings.length}
                              </span>
                            ) : (
                              <span className="text-[10px] text-slate-500">0</span>
                            )}
                          </div>
                          <div className="mt-1 text-xs font-medium leading-snug line-clamp-2">
                            {cell.techniqueName}
                          </div>
                          <div className="mt-2 flex flex-wrap gap-1">
                            {cell.rules.map((r) => (
                              <span
                                key={r.id}
                                className="font-mono text-[10px] px-1 py-0.5 rounded bg-slate-950/60 text-slate-300"
                              >
                                {r.id}
                              </span>
                            ))}
                          </div>
                        </button>
                      );
                    })
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Selected Technique Inspector */}
      {activeCell && (
        <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 space-y-3 border-b lg:border-b-0 lg:border-r border-slate-800 pb-4 lg:pb-0 lg:pr-5">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300">
                    {activeCell.techniqueId}
                  </span>
                  <span className="text-xs text-slate-400">{activeCell.tactic}</span>
                </div>
                <h3 className="text-base font-semibold text-slate-100 mt-1.5">
                  {activeCell.techniqueName}
                </h3>
              </div>
              {activeCell.highestSeverity ? (
                <span
                  className={`px-2 py-0.5 rounded border text-[11px] font-medium uppercase ${
                    SEVERITY_BADGE[activeCell.highestSeverity]
                  }`}
                >
                  {activeCell.highestSeverity}
                </span>
              ) : (
                <span className="px-2 py-0.5 rounded border border-slate-700 bg-slate-800 text-[11px] text-slate-400">
                  Not Triggered
                </span>
              )}
            </div>

            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5 text-cyan-400" />
                Mapped Detection Rules ({activeCell.rules.length})
              </div>
              {activeCell.rules.map((rule) => (
                <div
                  key={rule.id}
                  className="rounded border border-slate-800 bg-slate-950/70 p-2.5 text-xs space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-cyan-300">{rule.id}</span>
                    <span
                      className={`px-1.5 py-0.5 rounded border text-[10px] uppercase ${
                        SEVERITY_BADGE[rule.severity]
                      }`}
                    >
                      {rule.severity}
                    </span>
                  </div>
                  <div className="font-medium text-slate-200">{rule.title}</div>
                  {rule.rule_metadata?.event_id && (
                    <div className="font-mono text-[11px] text-slate-400">
                      Target Event IDs: {rule.rule_metadata.event_id.join(', ')}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-7 space-y-3">
            <div className="flex items-center justify-between">
              <div className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
                {activeCell.findings.length > 0 ? (
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                ) : (
                  <Shield className="w-3.5 h-3.5 text-slate-400" />
                )}
                Findings Observed in Current Evidence ({activeCell.findings.length})
              </div>
            </div>

            {activeCell.findings.length === 0 ? (
              <div className="rounded border border-dashed border-slate-800 bg-slate-950/40 p-6 text-center text-xs text-slate-400 flex flex-col items-center gap-2">
                <CheckCircle2 className="w-5 h-5 text-emerald-500/70" />
                <span>
                  No findings matched {activeCell.techniqueId} in the currently loaded event set.
                </span>
              </div>
            ) : (
              <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                {activeCell.findings.map((f) => (
                  <div
                    key={f.id}
                    className="rounded border border-slate-800 bg-slate-950/70 p-3 flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs text-cyan-300">{f.rule_id}</span>
                        <span className="text-xs font-medium text-slate-100 truncate">
                          {f.title}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-slate-400 font-mono">
                        <span>Host: {f.source_computer || 'N/A'}</span>
                        <span>EID: {f.evidence?.event_ids.join(', ')}</span>
                        <span>Record: {f.evidence?.record_ids.join(', ')}</span>
                        <span>{f.detected_at || ''}</span>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => onInspectFinding(f)}
                      className="shrink-0 inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 transition"
                    >
                      Inspect
                      <ArrowUpRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

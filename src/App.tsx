import { CaseStore, type RequestApi } from './components/CaseStore';
import { ReconstructionView } from './components/ReconstructionView';
import type { Reconstruction } from '../server/reconstruction';
import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  FileCode2,
  FileText,
  GitBranch,
  Grid3X3,
  Layers,
  Play,
  ShieldAlert,
  ShieldCheck,
  Upload,
  XCircle,
} from 'lucide-react';
import MitreMatrixView from './components/MitreMatrixView.tsx';

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

interface NormalizedEvent {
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

interface DetectionFinding {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: string;
  source_mode: string;
  source_computer: string | null;
  evidence: {
    source_file: string;
    source_sha256: string;
    record_ids: string[];
    event_ids: string[];
    matched_fields: string[];
    detected_at: string;
  } | null;
  mitre: {
    tactic: string | null;
    technique_id: string | null;
    technique_name: string | null;
  } | null;
  detected_at: string | null;
  status: string;
}

interface CorrelationResult {
  id: string;
  correlation_type: string;
  strategy: string;
  members: Array<{
    finding: DetectionFinding;
    role: string;
    sequence_index: number;
  }>;
  primary_explanation: {
    strategy: string;
    primary_key: string;
    primary_field: string;
    rule_ids: string[];
    mitre_tactic_progression: string[] | null;
  };
  first_seen: string;
  last_seen: string;
  duration_seconds: number;
  severity: Severity;
  confidence: string;
  tactics: string[];
  techniques: string[];
  source_computers: string[];
  total_record_ids: number;
  triggered_by_rule_id: string | null;
}

interface InvestigationPayload {
  reconstruction: Reconstruction[];
  provenance: {
    source_file: string;
    source_sha256: string;
    processed_at: string;
  };
  summary: {
    events_read: number;
    events_valid: number;
    events_malformed: number;
    rules_loaded: number;
    correlation_rules_loaded: number;
    total_findings: number;
    total_correlations: number;
    severity_summary: Record<string, number>;
    elapsed_seconds: number;
  };
  validation: Array<{
    index: number;
    record_id: string | null;
    event_id: string | null;
    valid: boolean;
    errors: string[];
  }>;
  lineErrors: string[];
  events: NormalizedEvent[];
  ruleStats: Array<{
    rule_id: string;
    rule_title: string;
    events_evaluated: number;
    findings: number;
    errors: number;
    execution_time_seconds: number;
  }>;
  findings: DetectionFinding[];
  correlations: CorrelationResult[];
  timeline: Array<{
    event: NormalizedEvent;
    findingsCount: number;
    highestSeverity: Severity | null;
    matchedRuleIds: string[];
  }>;
}

interface Fixture {
  id: string;
  name: string;
  sourceFile: string;
  description: string;
  category: string;
  xml: string;
}

interface DetectionRule {
  id: string;
  title: string;
  description: string;
  rule_class: string;
  severity: Severity;
  confidence: string;
  source_mode: string;
  conditions: unknown;
  threshold: { count: number; time_window_minutes: number; group_by: string[] } | null;
  rule_metadata?: {
    event_id?: number[] | null;
    log_source?: string | null;
  };
  mitre: { tactic: string | null; technique_id: string | null; technique_name: string | null } | null;
}

interface CorrelationRule {
  id: string;
  title: string;
  description: string;
  strategy: string;
  min_findings: number;
  max_time_window_minutes: number | null;
  required_tactics: string[];
  severity: Severity;
  confidence: string;
}

type ActiveTab = 'intake' | 'findings' | 'correlations' | 'mitre' | 'timeline' | 'rules';

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  high: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  medium: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  low: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  informational: 'bg-slate-700/40 text-slate-300 border-slate-600/50',
};

export default function App() {
  const [session,setSession] = useState<{role:string;secured:boolean;token:string;actorId?:string}|null>(null);
  const [error,setError] = useState('');
  async function login(token:string) {
    try {
      const response = await fetch('/api/session',{headers:token?{Authorization:'Bearer '+token}:{}});
      if (!response.ok) {
        if (token) setError(response.status===429?'Try again in one minute.':'Access denied.');
        return;
      }
      setSession({...await response.json(),token});
    } catch { setError('Cannot reach the server.'); }
  }
  useEffect(()=>{ if (import.meta.env.DEV) void login(''); },[]);
  const api:RequestApi = React.useCallback((url:string,options:RequestInit={})=>{
    const headers = new Headers(options.headers);
    if (session?.token) headers.set('Authorization','Bearer '+session.token);
    return fetch(url,{...options,headers,redirect:'error'});
  },[session]);
  if (!session) return <main className="min-h-screen bg-slate-950 text-white grid place-items-center p-6">
    <form className="max-w-sm w-full space-y-4 rounded-xl border border-slate-700 bg-slate-900 p-6"
      onSubmit={e=>{e.preventDefault(); const form=e.currentTarget;
        const token=String(new FormData(form).get('token')).trim(); form.reset(); void login(token);}}>
      <h1 className="text-xl font-semibold">Windows Log Investigation</h1>
      <label className="block text-sm">Access token
        <input name="token" type="password" autoComplete="off" required className="mt-2 w-full p-2 bg-slate-950 rounded border border-slate-600"/>
      </label>
      <button className="w-full bg-cyan-400 text-slate-950 font-semibold rounded py-2">Sign in</button>
      <p role="alert" className="text-sm text-rose-300">{error}</p>
    </form>
  </main>;
  return <div className="min-h-screen bg-slate-950">
    {session.secured && <div className="max-w-7xl mx-auto p-4 space-y-3">
      <div className="flex justify-end gap-4 text-sm text-slate-300">
        {session.actorId??session.role} ({session.role})
        <button className="text-cyan-300" onClick={()=>location.reload()}>Sign out</button>
      </div>
      <CaseStore api={api} role={session.role}/>
    </div>}
    {session.role==='analyst' && <Workspace api={api}/>}
  </div>;
}

function Workspace({api}:{api:RequestApi}) {

  const [activeTab, setActiveTab] = useState<ActiveTab>('intake');
  const [fixtures, setFixtures] = useState<Fixture[]>([]);
  const [selectedFixtureId, setSelectedFixtureId] = useState<string>('');
  const [inputMode, setInputMode] = useState<'xml' | 'jsonl'>('xml');
  const [sourceFile, setSourceFile] = useState<string>('Security-Incident-DC01.evtx.xml');
  const [rawInput, setRawInput] = useState<string>('');

  const [investigation, setInvestigation] = useState<InvestigationPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [detectionRules, setDetectionRules] = useState<DetectionRule[]>([]);
  const [correlationRules, setCorrelationRules] = useState<CorrelationRule[]>([]);
  const [eventSchema, setEventSchema] = useState<Record<string, unknown> | null>(null);

  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [selectedFinding, setSelectedFinding] = useState<DetectionFinding | null>(null);
  const [selectedEventIdx, setSelectedEventIdx] = useState<number>(0);

  async function runInvestigation(mode: 'xml' | 'jsonl', content: string, fileName: string) {
    setLoading(true);
    setError(null);
    try {
      const endpoint = mode === 'xml' ? '/api/investigate/xml' : '/api/investigate/jsonl';
      const body = mode === 'xml' ? { xml: content, sourceFile: fileName } : { jsonl: content, sourceFile: fileName };
      const res = await api(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Investigation pipeline failed');
      }
      setInvestigation(data as InvestigationPayload);
      setSelectedFinding((data.findings && data.findings[0]) || null);
      setSelectedEventIdx(0);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    async function init() {
      try {
        const [fixRes, rulesRes] = await Promise.all([
          api('/api/fixtures'),
          api('/api/rules'),
        ]);
        const fixData = await fixRes.json();
        const rulesData = await rulesRes.json();

        const loadedFixtures: Fixture[] = fixData.fixtures || [];
        setFixtures(loadedFixtures);
        setDetectionRules(rulesData.detectionRules || []);
        setCorrelationRules(rulesData.correlationRules || []);
        setEventSchema(rulesData.schema || null);

        if (loadedFixtures.length > 0) {
          const initial = loadedFixtures[0];
          setSelectedFixtureId(initial.id);
          setSourceFile(initial.sourceFile);
          setRawInput(initial.xml);
          await runInvestigation('xml', initial.xml, initial.sourceFile);
        }
      } catch (err) {
        setError((err as Error).message);
      }
    }
    void init();
  }, []);

  function handleSelectFixture(fixtureId: string) {
    const fix = fixtures.find((f) => f.id === fixtureId);
    if (!fix) return;
    setSelectedFixtureId(fix.id);
    setInputMode('xml');
    setSourceFile(fix.sourceFile);
    setRawInput(fix.xml);
    void runInvestigation('xml', fix.xml, fix.sourceFile);
  }

  async function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const files = Array.from(e.target.files ?? []);
    if (!files.length) return;
    if (files.reduce((size,f)=>size+f.size,0)>10*1024*1024) {
      setError('Temporary analysis is limited to 10 MiB. Use Save and analyze for larger normalized JSONL files.');
      return;
    }
    const jsonl = files.every(file => /\.jsonl?$/i.test(file.name));
    if (files.length > 1 && !jsonl) {
      setError('Select one XML file or multiple normalized JSONL files.');
      return;
    }
    try {
      // Preserve each record’s original source_file and source_sha256.
      const text = (await Promise.all(files.map(file => file.text()))).join('\n');
      const mode = jsonl ? 'jsonl' : 'xml';
      const name = files.map(file => file.name).join(', ');
      setInputMode(mode);
      setSourceFile(name);
      setRawInput(text);
      await runInvestigation(mode, text, name);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function handleExport(target: 'events' | 'findings' | 'correlations' | 'reconstruction', format: 'jsonl' | 'csv') {
    if (!investigation) return;
    const data =
      target === 'events'
        ? investigation.events
        : target === 'findings'
          ? investigation.findings
          : target === 'reconstruction' ? investigation.reconstruction : investigation.correlations;

    const res = await api('/api/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, format, data }),
    });
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `wli-${target}.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  const filteredFindings = useMemo(() => {
    if (!investigation) return [];
    if (severityFilter === 'all') return investigation.findings;
    return investigation.findings.filter((f) => f.severity === severityFilter);
  }, [investigation, severityFilter]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Header */}
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-4 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-center gap-3">
            <div className="h-10 w-10 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-300">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-slate-100">
                Windows Log Investigation & Digital Forensics Platform
              </h1>
              <p className="text-xs text-slate-400">
                XML/JSONL Ingestion · Schema 2020-12 Validation · YAML Detection Engine · Multi-Strategy Correlation
              </p>
            </div>
          </div>

          {investigation && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <button
                type="button"
                onClick={() => void handleExport('events', 'jsonl')}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 transition"
              >
                <Download className="w-3.5 h-3.5" />
                Events JSONL
              </button>
              <button
                type="button"
                onClick={() => void handleExport('findings', 'csv')}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 transition"
              >
                <Download className="w-3.5 h-3.5" />
                Findings CSV
              </button>
              <button
                type="button"
                onClick={() => void handleExport('findings', 'jsonl')}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 transition"
              >
                <Download className="w-3.5 h-3.5" />
                Findings JSONL
              </button>
              <button
                type="button"
                onClick={() => void handleExport('correlations', 'csv')}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 transition"
              >
                <Download className="w-3.5 h-3.5" />
                Correlations CSV
              </button>
            </div>
          )}
        </div>

        {/* Navigation Tabs */}
        <div className="max-w-7xl mx-auto px-4 sm:px-6 flex gap-1 overflow-x-auto border-t border-slate-800/80">
          {[
            { id: 'intake' as const, label: 'Evidence Intake', icon: FileCode2 },
            {
              id: 'findings' as const,
              label: `Detection Findings (${investigation?.summary.total_findings ?? 0})`,
              icon: ShieldAlert,
            },
            {
              id: 'correlations' as const,
              label: `Correlations (${investigation?.summary.total_correlations ?? 0})`,
              icon: GitBranch,
            },
            {
              id: 'mitre' as const,
              label: 'MITRE ATT&CK',
              icon: Grid3X3,
            },
            {
              id: 'timeline' as const,
              label: `Timeline & Normalized (${investigation?.events.length ?? 0})`,
              icon: Clock,
            },
            {
              id: 'rules' as const,
              label: `Rules & Schema (${detectionRules.length})`,
              icon: Layers,
            },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 whitespace-nowrap transition ${
                  active
                    ? 'border-cyan-400 text-cyan-300 bg-slate-800/40'
                    : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/60'
                }`}
              >
                <Icon className="w-4 h-4" />
                {tab.label}
              </button>
            );
          })}
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200 flex items-center gap-2">
            <XCircle className="w-4 h-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        {/* Provenance & Summary KPI Bar */}
        {investigation && (
          <section className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3.5">
              <div className="text-xs text-slate-400">Events Normalized</div>
              <div className="mt-1 text-2xl font-semibold font-mono text-slate-100">
                {investigation.summary.events_valid}
                <span className="text-xs font-normal text-slate-400 ml-1.5">
                  / {investigation.summary.events_read} read
                </span>
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3.5">
              <div className="text-xs text-slate-400">Schema 2020-12</div>
              <div className="mt-1 flex items-center gap-1.5 text-lg font-semibold">
                {investigation.summary.events_malformed === 0 ? (
                  <>
                    <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                    <span className="text-emerald-300">Valid</span>
                  </>
                ) : (
                  <>
                    <AlertTriangle className="w-5 h-5 text-amber-400" />
                    <span className="text-amber-300">
                      {investigation.summary.events_malformed} invalid
                    </span>
                  </>
                )}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3.5">
              <div className="text-xs text-slate-400">Detection Findings</div>
              <div className="mt-1 text-2xl font-semibold font-mono text-amber-300">
                {investigation.summary.total_findings}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3.5">
              <div className="text-xs text-slate-400">Correlations</div>
              <div className="mt-1 text-2xl font-semibold font-mono text-cyan-300">
                {investigation.summary.total_correlations}
              </div>
            </div>
            <div className="col-span-2 md:col-span-1 rounded-lg border border-slate-800 bg-slate-900/70 p-3.5">
              <div className="text-xs text-slate-400">Source SHA-256</div>
              <div
                className="mt-1.5 text-xs font-mono text-slate-300 truncate"
                title={investigation.provenance.source_sha256}
              >
                {investigation.provenance.source_sha256}
              </div>
              <div className="text-[11px] text-slate-500 truncate mt-0.5">
                {investigation.provenance.source_file}
              </div>
            </div>
          </section>
        )}

        {/* TAB 1: EVIDENCE INTAKE */}
        {activeTab === 'intake' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-4 space-y-4">
              <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3">
                <h2 className="text-sm font-semibold text-slate-200">
                  Built-in Scenarios & Synthetic Fixtures
                </h2>
                <p className="text-xs text-slate-400">
                  Select a repository fixture from <code className="text-slate-300">tests/fixtures/phase1/</code> or the multi-stage attack sequence.
                </p>
                <div className="space-y-2">
                  {fixtures.map((fix) => (
                    <button
                      key={fix.id}
                      type="button"
                      onClick={() => handleSelectFixture(fix.id)}
                      className={`w-full text-left rounded-md border p-3 transition ${
                        selectedFixtureId === fix.id
                          ? 'border-cyan-500/60 bg-cyan-500/10'
                          : 'border-slate-800 bg-slate-950/50 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-medium text-slate-100">{fix.name}</span>
                        <span className="text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
                          {fix.category === 'attack_scenario' ? 'Scenario' : 'Fixture'}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-400 leading-relaxed">
                        {fix.description}
                      </p>
                    </button>
                  ))}
                </div>
              </div>

              {investigation && (
                <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2.5">
                  <h3 className="text-sm font-semibold text-slate-200">Rule Execution Summary</h3>
                  <div className="space-y-1.5 max-h-72 overflow-y-auto pr-1">
                    {investigation.ruleStats.map((rs) => (
                      <div
                        key={rs.rule_id}
                        className="flex items-center justify-between text-xs py-1 border-b border-slate-800/70 last:border-0"
                      >
                        <div className="truncate pr-2">
                          <span className="font-mono text-slate-300">{rs.rule_id}</span>
                          <span className="text-slate-500 ml-1.5">{rs.rule_title}</span>
                        </div>
                        <span
                          className={`font-mono px-1.5 py-0.5 rounded ${
                            rs.findings > 0
                              ? 'bg-amber-500/20 text-amber-300'
                              : 'bg-slate-800 text-slate-400'
                          }`}
                        >
                          {rs.findings}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="lg:col-span-8 rounded-lg border border-slate-800 bg-slate-900/60 p-4 flex flex-col gap-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setInputMode('xml')}
                    className={`px-3 py-1.5 rounded text-xs font-medium border ${
                      inputMode === 'xml'
                        ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                        : 'border-slate-700 bg-slate-800 text-slate-300'
                    }`}
                  >
                    Windows Event XML
                  </button>
                  <button
                    type="button"
                    onClick={() => setInputMode('jsonl')}
                    className={`px-3 py-1.5 rounded text-xs font-medium border ${
                      inputMode === 'jsonl'
                        ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                        : 'border-slate-700 bg-slate-800 text-slate-300'
                    }`}
                  >
                    Normalized JSONL
                  </button>
                </div>

                <div className="flex items-center gap-2">
                  <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer transition">
                    <Upload className="w-3.5 h-3.5" />
                    Upload XML or JSONL files
                    <input
                      type="file" multiple
                      accept=".xml,.jsonl,.json"
                      onChange={handleFileUpload}
                      className="hidden"
                    />
                  </label>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => void runInvestigation(inputMode, rawInput, sourceFile)}
                    className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-xs transition"
                  >
                    <Play className="w-3.5 h-3.5" />
                    {loading ? 'Running Pipeline...' : 'Run Investigation Pipeline'}
                  </button>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <span className="text-xs text-slate-400 shrink-0">Provenance source_file:</span>
                <input
                  type="text"
                  value={sourceFile}
                  onChange={(e) => setSourceFile(e.target.value)}
                  className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <textarea
                value={rawInput}
                onChange={(e) => setRawInput(e.target.value)}
                spellCheck={false}
                placeholder={
                  inputMode === 'xml'
                    ? 'Paste <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">...</Event> XML...'
                    : 'Paste normalized JSONL records (one JSON object per line)...'
                }
                className="w-full h-[460px] rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200 leading-relaxed focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>
        )}

        {/* TAB 2: DETECTION FINDINGS */}
        {activeTab === 'findings' && investigation && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => setSeverityFilter(sev)}
                      className={`px-2.5 py-1 rounded text-xs font-medium border capitalize ${
                        severityFilter === sev
                          ? 'border-cyan-400 bg-cyan-500/15 text-cyan-200'
                          : 'border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {sev}
                      {sev !== 'all' && investigation.summary.severity_summary[sev]
                        ? ` (${investigation.summary.severity_summary[sev]})`
                        : ''}
                    </button>
                  ))}
                </div>
              </div>

              {filteredFindings.length === 0 ? (
                <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-8 text-center text-sm text-slate-400">
                  No detection findings match the current filter.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {filteredFindings.map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setSelectedFinding(f)}
                      className={`w-full text-left rounded-lg border p-3.5 transition ${
                        selectedFinding?.id === f.id
                          ? 'border-cyan-500/60 bg-slate-900'
                          : 'border-slate-800 bg-slate-900/50 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs text-cyan-300">{f.rule_id}</span>
                            <span className="text-sm font-medium text-slate-100">{f.title}</span>
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
                            <span>Host: {f.source_computer || 'N/A'}</span>
                            <span>Event ID: {f.evidence?.event_ids.join(', ')}</span>
                            <span>Record ID: {f.evidence?.record_ids.join(', ')}</span>
                            {f.mitre?.technique_id && (
                              <span className="text-slate-300">
                                {f.mitre.technique_id} ({f.mitre.tactic})
                              </span>
                            )}
                          </div>
                        </div>
                        <span
                          className={`px-2 py-0.5 rounded border text-[11px] font-medium uppercase ${SEVERITY_BADGE[f.severity]}`}
                        >
                          {f.severity}
                        </span>
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="lg:col-span-5">
              {selectedFinding ? (
                <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-4 sticky top-4">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="text-xs font-mono text-cyan-300">
                        {selectedFinding.id}
                      </div>
                      <h3 className="text-base font-semibold text-slate-100 mt-0.5">
                        {selectedFinding.title}
                      </h3>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded border text-[11px] font-medium uppercase ${SEVERITY_BADGE[selectedFinding.severity]}`}
                    >
                      {selectedFinding.severity}
                    </span>
                  </div>

                  <p className="text-xs text-slate-300 leading-relaxed">
                    {selectedFinding.description}
                  </p>

                  <div className="grid grid-cols-2 gap-2 text-xs border-t border-slate-800 pt-3">
                    <div>
                      <span className="text-slate-500">Confidence:</span>{' '}
                      <span className="text-slate-200 capitalize">{selectedFinding.confidence}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Status:</span>{' '}
                      <span className="text-slate-200">{selectedFinding.status}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">MITRE Tactic:</span>{' '}
                      <span className="text-slate-200">{selectedFinding.mitre?.tactic || 'N/A'}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Technique:</span>{' '}
                      <span className="text-slate-200">
                        {selectedFinding.mitre?.technique_id || 'N/A'}
                      </span>
                    </div>
                    <div className="col-span-2">
                      <span className="text-slate-500">Detected At (Event UTC):</span>{' '}
                      <span className="font-mono text-slate-200">
                        {selectedFinding.detected_at || 'N/A'}
                      </span>
                    </div>
                  </div>

                  {selectedFinding.evidence && (
                    <div className="rounded border border-slate-800 bg-slate-950 p-3 space-y-1.5 text-xs">
                      <div className="font-medium text-slate-300">Evidence Provenance</div>
                      <div className="font-mono text-slate-400">
                        source_file: <span className="text-slate-200">{selectedFinding.evidence.source_file}</span>
                      </div>
                      <div className="font-mono text-slate-400 break-all">
                        source_sha256: <span className="text-slate-200">{selectedFinding.evidence.source_sha256}</span>
                      </div>
                      <div className="font-mono text-slate-400">
                        matched_fields:{' '}
                        <span className="text-cyan-300">
                          {selectedFinding.evidence.matched_fields.join(', ')}
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-6 text-center text-xs text-slate-400">
                  Select a finding to inspect evidence provenance and MITRE ATT&CK metadata.
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 3: CORRELATIONS */}
        {activeTab === 'correlations' && investigation && (
          <div className="space-y-4">
            {!!investigation.reconstruction?.length && (
              <ReconstructionView key={investigation.provenance.source_sha256} links={investigation.reconstruction}
                onExport={() => void handleExport('reconstruction', 'jsonl')} />
            )}
            {investigation.correlations.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-8 text-center text-sm text-slate-400">
                No correlation clusters formed for this evidence set (requires 2+ related findings).
              </div>
            ) : (
              investigation.correlations.map((corr) => (
                <div
                  key={corr.id}
                  className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-3"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 font-mono text-xs">
                          {corr.strategy}
                        </span>
                        <span className="text-xs uppercase tracking-wider text-slate-400">
                          {corr.correlation_type}
                        </span>
                        {corr.triggered_by_rule_id && (
                          <span className="font-mono text-xs text-amber-300">
                            Rule: {corr.triggered_by_rule_id}
                          </span>
                        )}
                      </div>
                      <div className="mt-1 font-mono text-xs text-slate-400">{corr.id}</div>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-xs text-slate-400">
                        Duration: <span className="font-mono text-slate-200">{corr.duration_seconds}s</span>
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded border text-[11px] font-medium uppercase ${SEVERITY_BADGE[corr.severity]}`}
                      >
                        {corr.severity}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-4 text-xs text-slate-300">
                    <div>
                      <span className="text-slate-500">Primary Key:</span>{' '}
                      <span className="font-mono">{corr.primary_explanation.primary_key}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Tactics:</span>{' '}
                      <span>{corr.tactics.join(' → ') || 'N/A'}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Techniques:</span>{' '}
                      <span className="font-mono">{corr.techniques.join(', ') || 'N/A'}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Hosts:</span>{' '}
                      <span className="font-mono">{corr.source_computers.join(', ') || 'N/A'}</span>
                    </div>
                  </div>

                  <div className="border-t border-slate-800 pt-3 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
                    {corr.members.map((m) => (
                      <div
                        key={`${corr.id}-${m.finding.id}-${m.sequence_index}`}
                        className="rounded border border-slate-800 bg-slate-950/70 p-2.5 text-xs space-y-1"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-cyan-300">{m.finding.rule_id}</span>
                          <span className="uppercase text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
                            {m.role}
                          </span>
                        </div>
                        <div className="font-medium text-slate-200 truncate">{m.finding.title}</div>
                        <div className="font-mono text-[11px] text-slate-400">
                          Event {m.finding.evidence?.event_ids.join(',')} · Record{' '}
                          {m.finding.evidence?.record_ids.join(',')}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {/* TAB 4: MITRE ATT&CK MATRIX */}
        {activeTab === 'mitre' && (
          <MitreMatrixView
            rules={detectionRules}
            findings={investigation?.findings ?? []}
            onInspectFinding={(finding) => {
              const matched = investigation?.findings.find((f) => f.id === finding.id) ?? null;
              if (matched) {
                setSelectedFinding(matched);
                setSeverityFilter('all');
                setActiveTab('findings');
              }
            }}
          />
        )}

        {/* TAB 5: TIMELINE & NORMALIZED INSPECTOR */}
        {activeTab === 'timeline' && investigation && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-6 space-y-2">
              {investigation.timeline.map((item, idx) => {
                const ev = item.event;
                return (
                  <button
                    key={`${ev.record_id}-${idx}`}
                    type="button"
                    onClick={() => setSelectedEventIdx(idx)}
                    className={`w-full text-left rounded-lg border p-3 transition ${
                      selectedEventIdx === idx
                        ? 'border-cyan-500/60 bg-slate-900'
                        : 'border-slate-800 bg-slate-900/50 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300">
                          EID {ev.event_id ?? '?'}
                        </span>
                        <span className="text-xs font-mono text-slate-300">
                          Record #{ev.record_id ?? '?'}
                        </span>
                        <CheckCircle2 aria-label="Validated" className="w-3.5 h-3.5 text-emerald-400" />
                      </div>
                      {item.findingsCount > 0 && item.highestSeverity && (
                        <span
                          className={`px-2 py-0.5 rounded border text-[10px] font-medium uppercase ${SEVERITY_BADGE[item.highestSeverity]}`}
                        >
                          {item.findingsCount} finding{item.findingsCount > 1 ? 's' : ''}
                        </span>
                      )}
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
                      <span className="font-mono text-slate-300">
                        {ev.timestamp_utc ?? ev.timestamp ?? 'No timestamp'}
                      </span>
                      <span>{ev.computer ?? 'Unknown host'}</span>
                      {ev.user_name && <span>User: {ev.user_name}</span>}
                      {ev.process_name && <span>Proc: {ev.process_name}</span>}
                    </div>
                  </button>
                );
              })}
            </div>

            <div className="lg:col-span-6">
              {investigation.timeline[selectedEventIdx] && (
                <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-3 sticky top-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                      <FileText className="w-4 h-4 text-cyan-400" />
                      Normalized Event Record (Schema 2020-12)
                    </h3>
                    <span className="text-xs font-mono text-slate-400">
                      {investigation.timeline[selectedEventIdx].matchedRuleIds.length > 0
                        ? `Matched: ${investigation.timeline[selectedEventIdx].matchedRuleIds.join(', ')}`
                        : 'No rule match'}
                    </span>
                  </div>
                  <pre className="rounded-md border border-slate-800 bg-slate-950 p-3 text-xs font-mono text-slate-200 overflow-x-auto max-h-[540px]">
                    {JSON.stringify(investigation.timeline[selectedEventIdx].event, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 5: RULES & SCHEMA */}
        {activeTab === 'rules' && (
          <div className="space-y-6">
            <div>
              <h2 className="text-sm font-semibold text-slate-200 mb-3">
                Detection Rules Loaded from <code className="text-cyan-300">configs/rules/</code> ({detectionRules.length})
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {detectionRules.map((rule) => (
                  <div
                    key={rule.id}
                    className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <span className="font-mono text-xs text-cyan-300">{rule.id}</span>
                        <h3 className="text-sm font-semibold text-slate-100">{rule.title}</h3>
                      </div>
                      <span
                        className={`px-2 py-0.5 rounded border text-[11px] font-medium uppercase ${SEVERITY_BADGE[rule.severity]}`}
                      >
                        {rule.severity}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">{rule.description}</p>
                    <div className="flex flex-wrap gap-3 text-[11px] text-slate-300 pt-1">
                      <span>Class: {rule.rule_class}</span>
                      {rule.mitre?.technique_id && (
                        <span>
                          MITRE: {rule.mitre.technique_id} ({rule.mitre.tactic})
                        </span>
                      )}
                      {rule.threshold && (
                        <span className="text-amber-300">
                          Threshold: {rule.threshold.count} events / {rule.threshold.time_window_minutes}m
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h2 className="text-sm font-semibold text-slate-200 mb-3">
                Correlation Rules Loaded from{' '}
                <code className="text-cyan-300">configs/correlation_rules/</code> ({correlationRules.length})
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {correlationRules.map((cr) => (
                  <div
                    key={cr.id}
                    className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-2"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <span className="font-mono text-xs text-cyan-300">{cr.id}</span>
                        <h3 className="text-sm font-semibold text-slate-100">{cr.title}</h3>
                      </div>
                      <span
                        className={`px-2 py-0.5 rounded border text-[11px] font-medium uppercase ${SEVERITY_BADGE[cr.severity]}`}
                      >
                        {cr.severity}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">{cr.description}</p>
                    <div className="text-[11px] text-slate-300 space-y-0.5">
                      <div>Min Findings: {cr.min_findings}</div>
                      <div>Window: {cr.max_time_window_minutes ?? 'None'} min</div>
                      <div>Required Tactics: {cr.required_tactics.join(', ') || 'None'}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {eventSchema && (
              <div>
                <h2 className="text-sm font-semibold text-slate-200 mb-3">
                  Formal Normalized Event Schema (<code className="text-cyan-300">schemas/normalized_event.schema.json</code>)
                </h2>
                <pre className="rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs font-mono text-slate-300 overflow-x-auto max-h-80">
                  {JSON.stringify(eventSchema, null, 2)}
                </pre>
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
}

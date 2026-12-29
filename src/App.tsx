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

type ActiveTab = 'overview' | 'intake' | 'findings' | 'correlations' | 'mitre' | 'timeline' | 'rules';

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  high: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  medium: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  low: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  informational: 'bg-slate-700/40 text-slate-300 border-slate-600/50',
};

type View = ActiveTab | 'cases' | 'monitor';
type Session = {role:string;secured:boolean;token:string;actorId?:string};
const NAV: {label:string;items:{id:View;name:string;hint:string;icon:typeof ShieldCheck}[]}[] = [
  {label:'Investigation',items:[
    {id:'overview',name:'Overview',hint:'Investigation summary',icon:ShieldCheck},
    {id:'intake',name:'Evidence intake',hint:'Load and analyze logs',icon:FileCode2},
    {id:'findings',name:'Detection findings',hint:'Review detection leads',icon:ShieldAlert},
    {id:'correlations',name:'Correlations',hint:'Connect related activity',icon:GitBranch},
    {id:'timeline',name:'Timeline',hint:'Inspect normalized records',icon:Clock},
    {id:'mitre',name:'MITRE ATT&CK',hint:'Review mapped techniques',icon:Grid3X3},
  ]},
  {label:'Management',items:[
    {id:'cases',name:'Saved investigations',hint:'Evidence and case history',icon:FileText},
    {id:'rules',name:'Rules & schema',hint:'Detection configuration',icon:Layers},
    {id:'monitor',name:'Service monitoring',hint:'Health and audit integrity',icon:ShieldCheck},
  ]},
];
const PAGE_COPY:Record<ActiveTab,{title:string;description:string}> = {
  overview:{title:'Investigation overview',description:'Start with the evidence, review detection leads, then document your conclusions.'},
  intake:{title:'Evidence intake',description:'Load an example, upload XML or normalized JSONL, or enter your own source.'},
  findings:{title:'Detection findings',description:'Inspect rule matches, assess severity and trace each finding to its evidence.'},
  correlations:{title:'Correlations & reconstruction',description:'Review relationships across records and possible sequences; validate them before drawing conclusions.'},
  timeline:{title:'Event timeline',description:'Inspect normalized records in order, with timestamps, hosts and evidence provenance.'},
  mitre:{title:'MITRE ATT&CK',description:'Explore techniques mapped to the detected activity. A mapping is not proof of an attack.'},
  rules:{title:'Rules & schema',description:'Inspect loaded detection rules, correlation rules and the normalized event contract.'},
};

export default function App() {
  const [session,setSession] = useState<Session|null>(null);
  const [error,setError] = useState('');
  const [signingIn,setSigningIn]=useState(false);
  const [view,setView]=useState<View>('overview');
  async function login(token:string) {
    setError('');setSigningIn(true);
    try {
      const response = await fetch('/api/session',{headers:token?{Authorization:'Bearer '+token}:{}});
      if (!response.ok) {
        if (token) setError(response.status===429?'Try again in one minute.':'Access denied. Check your token.');
        return;
      }
      const body=await response.json();
      setSession({...body,token});
      setView(body.role==='monitor'?'monitor':body.role==='reviewer'?'cases':'overview');
    } catch { setError('Cannot reach the server. Check that WLI is running.'); }
    finally{setSigningIn(false);}
  }
  useEffect(()=>{ if (import.meta.env.DEV) void login(''); },[]);
  const api:RequestApi = React.useCallback((url:string,options:RequestInit={})=>{
    const headers = new Headers(options.headers);
    if (session?.token) headers.set('Authorization','Bearer '+session.token);
    return fetch(url,{...options,headers,redirect:'error'});
  },[session]);
  const navigate=(next:View)=>{setView(next);window.scrollTo({top:0,behavior:'auto'});};
  if (!session) return <main className="wli-login min-h-screen text-slate-100 grid place-items-center p-5">
    <form className="wli-card w-full max-w-md space-y-6 p-6 sm:p-9"
      onSubmit={e=>{e.preventDefault(); const form=e.currentTarget;
        const token=String(new FormData(form).get('token')).trim(); form.reset(); void login(token);}}>
      <div className="wli-brand-icon w-12 h-12"><ShieldCheck size={25}/></div>
      <div><p className="wli-eyebrow">WLI & DFP</p><h1 className="mt-2 text-2xl font-semibold">Sign in to investigations</h1>
      <p className="mt-2 text-sm text-slate-400 leading-relaxed">Windows Log Investigation & Digital Forensics Platform. Enter your authorized access token.</p></div>
      <label className="block text-sm font-medium">Access token
        <input name="token" type="password" autoComplete="off" required className="wli-input mt-2 w-full p-3" placeholder="Paste your access token"/>
      </label>
      <button disabled={signingIn} className="wli-primary w-full py-3">{signingIn?'Signing in…':'Sign in'}</button>
      <p role="alert" className="text-sm text-rose-300">{error}</p>
      <p className="text-xs text-slate-400 border-t border-slate-700 pt-4">Keep access tokens private. Evidence stays within the configured server environment.</p>
    </form>
  </main>;
  const allowed=(id:View)=>session.role==='analyst'?id!=='monitor'&&(id!=='cases'||session.secured):session.role==='reviewer'?id==='cases':id==='monitor';
  const casesVisible=view==='cases'||view==='monitor';
  return <div className="wli-app min-h-screen text-slate-100">
    <a href="#wli-content" className="wli-skip">Skip to content</a>
    <header className="wli-global-header">
      <div className="flex items-center gap-3 min-w-0">
        <div className="wli-brand-icon"><ShieldCheck className="w-5 h-5"/></div>
        <div className="min-w-0"><p className="text-sm font-bold tracking-wide text-slate-100">WLI & DFP</p>
          <p className="text-xs text-slate-400 truncate">Windows Log Investigation & Digital Forensics</p></div>
      </div>
      <div className="flex items-center justify-end gap-2 sm:gap-4 flex-wrap">
        <span className="wli-chip"><span className="wli-dot"/>{session.secured?'Authenticated':'Development'}</span>
        <span className="text-xs text-slate-300 truncate max-w-[180px]" title={session.actorId??session.role}>{session.actorId??session.role} · {session.role}</span>
        {session.secured&&<button className="wli-secondary" type="button" onClick={()=>location.reload()}>Sign out</button>}
      </div>
    </header>
    <div className="wli-shell">
      <aside className="wli-sidebar">
        <nav className="wli-nav" aria-label="Investigation navigation">
          {NAV.map(group=>{
            const items=group.items.filter(item=>allowed(item.id));
            return items.length>0&&<div key={group.label} className="wli-nav-group">
              <p className="wli-nav-label">{group.label}</p>
              {items.map(item=><button key={item.id} type="button" aria-current={view===item.id?'page':undefined}
                className={'wli-nav-link '+(view===item.id?'is-active':'')} onClick={()=>navigate(item.id)}>
                <item.icon className="w-4 h-4 shrink-0" aria-hidden="true"/>
                <span className="min-w-0"><span className="block text-sm font-medium">{item.name}</span><span className="wli-nav-hint">{item.hint}</span></span>
              </button>)}
            </div>;
          })}
        </nav>
        <div className="wli-sidebar-note"><ShieldCheck className="w-4 h-4 text-teal-300"/><p>Findings are leads, not proof. Verify provenance before disposition.</p></div>
      </aside>
      <main className="wli-page" id="wli-content">
        {session.role==='analyst'&&<div hidden={casesVisible}>
          <Workspace api={api} activeTab={casesVisible?'overview':view as ActiveTab} navigate={navigate} canSave={session.secured}/>
        </div>}
        {session.secured&&<div hidden={!casesVisible}>
          <section className="wli-page-heading">
            <div><p className="wli-eyebrow">Management</p><h1>{view==='monitor'?'Service monitoring':'Saved investigations'}</h1>
              <p>{view==='monitor'?'Verify operational health and audit integrity.':'Preserve evidence, revisit cases and generate verified reports.'}</p></div>
          </section>
          <CaseStore api={api} role={session.role}/>
        </div>}
      </main>
    </div>
  </div>;
}

function Workspace({api,activeTab,navigate,canSave}:{api:RequestApi;activeTab:ActiveTab;navigate:(view:View)=>void;canSave:boolean}) {
  const [lastRun,setLastRun]=useState<{mode:'xml'|'jsonl';content:string;fileName:string;origin:'demo'|'provided'}|null>(null);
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

  async function runInvestigation(mode: 'xml' | 'jsonl', content: string, fileName: string, origin:'demo'|'provided'='provided') {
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
      setLastRun({mode,content,fileName,origin});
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
          await runInvestigation('xml', initial.xml, initial.sourceFile,'demo');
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
    void runInvestigation('xml', fix.xml, fix.sourceFile,'demo');
  }

  async function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const files = Array.from(e.target.files ?? []);
    e.target.value='';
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
      setSelectedFixtureId('');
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

  const selectedFixture=fixtures.find(x=>x.id===selectedFixtureId);
  const draftIsDemo=!!selectedFixture&&inputMode==='xml'&&sourceFile===selectedFixture.sourceFile&&rawInput===selectedFixture.xml;
  const draftChanged=!!lastRun&&(lastRun.mode!==inputMode||lastRun.content!==rawInput||lastRun.fileName!==sourceFile);
  const runStatus=loading?'Analysis running':!investigation?'No results yet':draftChanged||error?'Previous run':'Analysis completed';
  const summary=investigation?.summary;
  const exportButtons=(<div className="wli-export-options">
    {([['events','jsonl','Events JSONL'],['findings','csv','Findings CSV'],['findings','jsonl','Findings JSONL'],['correlations','csv','Correlations CSV']] as const).map(([target,format,label])=>
      <button key={label} type="button" className="wli-secondary" onClick={()=>void handleExport(target,format)}><Download size={14}/>{label}</button>)}
  </div>);
  return (
    <div className="wli-workspace space-y-5" aria-busy={loading}>
      <section className="wli-page-heading">
        <div><p className="wli-eyebrow">Investigation workspace</p><h1>{PAGE_COPY[activeTab].title}</h1><p>{PAGE_COPY[activeTab].description}</p></div>
        {investigation&&<details className="wli-export"><summary><Download size={15}/> Export results</summary>{exportButtons}</details>}
      </section>
      {error&&<div role="alert" className="wli-alert"><XCircle className="w-5 h-5 shrink-0"/><span>{error}</span></div>}
      <div className="wli-context-bar" role="status">
        <div className="flex flex-wrap gap-2 items-center min-w-0">
          <span className={'wli-chip '+(loading||draftChanged||error?'wli-warning':investigation?'wli-success':'')}>{runStatus}</span>
          {lastRun&&<span className="wli-chip">{lastRun.origin==='demo'?'Synthetic example':'Provided evidence'}</span>}
          {lastRun&&<span className="text-xs text-slate-300 break-all">{lastRun.fileName}</span>}
        </div>
        <span className="text-xs text-slate-400">{investigation?'Temporary analysis · not saved':'Load a source to begin'}</span>
      </div>
      {(activeTab==='overview'||activeTab==='intake')&&<section className="wli-stat-grid" aria-label="Investigation results">
        <article className="wli-stat"><span>Validated events</span><strong>{summary?summary.events_valid:'—'}</strong><small>{summary?summary.events_read+' received':'Awaiting analysis'}</small></article>
        <article className="wli-stat"><span>Schema validation</span><strong className={summary?.events_malformed?'text-amber-300':'text-teal-300'}>{summary?(summary.events_malformed===0?'Valid':summary.events_malformed+' invalid'):'—'}</strong><small>Normalized event schema</small></article>
        <button className="wli-stat wli-stat-button" type="button" onClick={()=>navigate('findings')}><span>Detection findings</span><strong className="text-amber-300">{summary?.total_findings??'—'}</strong><small>Review rule matches →</small></button>
        <button className="wli-stat wli-stat-button" type="button" onClick={()=>navigate('correlations')}><span>Correlations</span><strong className="text-cyan-300">{summary?.total_correlations??'—'}</strong><small>Inspect related activity →</small></button>
      </section>}
      {activeTab==='overview'&&<div className="space-y-5">
        <section className="grid gap-4 lg:grid-cols-2">
          <article className="wli-card p-6 space-y-3">
            <div className="wli-brand-icon"><FileCode2 size={20}/></div><h2 className="text-lg font-semibold">Start an investigation</h2>
            <p className="text-sm text-slate-400">Choose a synthetic example or provide XML / normalized JSONL. Temporary analysis lets you explore events without storing a saved case.</p>
            <button className="wli-primary" type="button" onClick={()=>navigate('intake')}>Open evidence intake</button>
          </article>
          {canSave?<article className="wli-card p-6 space-y-3">
            <div className="wli-brand-icon"><FileText size={20}/></div><h2 className="text-lg font-semibold">Manage saved evidence</h2>
            <p className="text-sm text-slate-400">Create a signed case, check original bytes, review findings and preserve analyst notes separately from evidence.</p>
            <button className="wli-secondary" type="button" onClick={()=>navigate('cases')}>Open saved investigations</button>
          </article>:<article className="wli-card p-6 space-y-3"><h2 className="text-lg font-semibold">Temporary development session</h2><p className="text-sm text-slate-400">Saved cases require a secured server session. Temporary investigation remains available.</p></article>}
        </section>
        <section className="wli-card p-5 space-y-4"><h2 className="text-lg font-semibold">Investigation workflow</h2>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {([{id:'intake',n:'01',title:'Load evidence',desc:'Choose source and validate format.'},{id:'findings',n:'02',title:'Review findings',desc:'Inspect severity and rule matches.'},
              {id:'correlations',n:'03',title:'Connect activity',desc:'Examine possible relationships.'},{id:'timeline',n:'04',title:'Trace records',desc:'Verify timestamps and provenance.'}] as const).map(step=>
                <button className="wli-workflow-step" key={step.id} onClick={()=>navigate(step.id)} type="button"><span className="wli-step-number">{step.n}</span><strong>{step.title}</strong><small>{step.desc}</small></button>)}
          </div>
        </section>
      </div>}
      {activeTab==='intake'&&<div className="space-y-5">
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
          <section className="wli-card p-5 space-y-4">
            <div className="flex items-start gap-3"><span className="wli-step-number">01</span><div><h2 className="text-base font-semibold">Choose an evidence source</h2><p className="text-sm text-slate-400">Examples are fictional records for training.</p></div></div>
            <label className="block text-sm font-medium">Built-in scenario
              <select className="wli-input mt-2 w-full p-3" value={selectedFixtureId} onChange={e=>{if(e.target.value)handleSelectFixture(e.target.value);}} disabled={loading||!fixtures.length}>
                <option value="">Select an example</option>{fixtures.map(fix=><option key={fix.id} value={fix.id}>{fix.name}</option>)}
              </select>
            </label>
            {selectedFixture&&<div className="wli-subcard p-3"><span className="wli-chip">Synthetic example</span><p className="text-sm text-slate-300 mt-2 leading-relaxed">{selectedFixture.description}</p></div>}
            <div className="border-t border-slate-700 pt-4 space-y-3">
              <h3 className="text-sm font-semibold">Upload your own file</h3><p className="text-xs text-slate-400">One XML or multiple normalized JSONL files; up to 10 MiB total for temporary analysis.</p>
              <label className="wli-secondary cursor-pointer justify-center w-full"><Upload size={16}/> Upload XML or JSONL files
                <input type="file" multiple accept=".xml,.jsonl,.json" onChange={handleFileUpload} className="sr-only" disabled={loading}/>
              </label>
              {canSave&&<button className="text-cyan-300 text-sm underline" onClick={()=>navigate('cases')} type="button">Need to retain a case? Open saved investigations.</button>}
            </div>
          </section>
          <section className="wli-card min-w-0 p-5 space-y-4">
            <div className="flex items-start gap-3"><span className="wli-step-number">02</span><div><h2 className="text-base font-semibold">Configure & run</h2><p className="text-sm text-slate-400">Review the selected format and evidence name before analysis.</p></div></div>
            <div className="flex flex-wrap gap-2" aria-label="Evidence format">
              <button type="button" aria-pressed={inputMode==='xml'} className={'wli-toggle '+(inputMode==='xml'?'is-active':'')} onClick={()=>setInputMode('xml')}>Windows Event XML</button>
              <button type="button" aria-pressed={inputMode==='jsonl'} className={'wli-toggle '+(inputMode==='jsonl'?'is-active':'')} onClick={()=>setInputMode('jsonl')}>Normalized JSONL</button>
            </div>
            <label className="block text-sm font-medium">Source file name<input type="text" value={sourceFile} onChange={e=>setSourceFile(e.target.value)} className="wli-input w-full p-2.5 mt-2 font-mono text-xs"/></label>
            <details className="wli-disclosure">
              <summary>Show / edit raw evidence <span className="text-xs text-slate-400">({rawInput.length.toLocaleString()} characters)</span></summary>
              <textarea aria-label="Raw evidence" value={rawInput} onChange={e=>setRawInput(e.target.value)} spellCheck={false}
                placeholder={inputMode==='xml'?'Paste Windows Event XML…':'Paste normalized JSONL records…'} className="wli-input w-full h-64 p-3 font-mono text-xs leading-relaxed mt-3 resize-y"/>
            </details>
            <button type="button" disabled={loading||!rawInput.trim()} onClick={()=>void runInvestigation(inputMode,rawInput,sourceFile,draftIsDemo?'demo':'provided')} className="wli-primary"><Play size={16}/>{loading?'Running analysis…':'Run investigation'}</button>
            {draftChanged&&<p className="text-amber-300 text-xs">The source has been edited. Run analysis again to update the displayed results.</p>}
          </section>
        </div>
        <section className="wli-card p-5 space-y-3"><div className="flex items-start gap-3"><span className="wli-step-number">03</span><div><h2 className="text-base font-semibold">Review the results</h2><p className="text-sm text-slate-400">Check the normalized events, findings and related activity before reaching conclusions.</p></div></div>
          <div className="flex flex-wrap gap-2"><button className="wli-secondary" type="button" onClick={()=>navigate('findings')}>View findings</button><button className="wli-secondary" type="button" onClick={()=>navigate('correlations')}>View correlations</button><button className="wli-secondary" type="button" onClick={()=>navigate('timeline')}>Inspect timeline</button></div>
        </section>
      </div>}
      {investigation&&(activeTab==='overview'||activeTab==='intake')&&<details className="wli-card wli-disclosure p-4">
        <summary>Source provenance & rule execution <span className="text-slate-400 text-xs">Technical details</span></summary>
        <div className="mt-3 space-y-3"><p className="text-xs text-slate-400">Source SHA-256</p><code className="block break-all text-xs text-cyan-200">{investigation.provenance.source_sha256}</code>
          <p className="text-xs text-slate-400">Processed at: {investigation.provenance.processed_at}</p>
          <div className="overflow-x-auto"><table className="wli-table"><thead><tr><th>Rule</th><th>Events evaluated</th><th>Findings</th><th>Errors</th></tr></thead><tbody>{investigation.ruleStats.map(rs=><tr key={rs.rule_id}><td><div className="text-slate-100">{rs.rule_title}</div><code className="text-slate-400">{rs.rule_id}</code></td><td>{rs.events_evaluated}</td><td>{rs.findings}</td><td>{rs.errors}</td></tr>)}</tbody></table></div>
        </div></details>}
      {!investigation&&(['findings','correlations','timeline'] as string[]).includes(activeTab)&&<div className="wli-card p-8 text-center"><h2 className="font-semibold">No investigation results</h2><p className="text-slate-400 text-sm mt-2">Run evidence analysis to populate this view.</p><button className="wli-primary mt-4" onClick={()=>navigate('intake')}>Open evidence intake</button></div>}
        {/* TAB 2: DETECTION FINDINGS */}
        {activeTab === 'findings' && investigation && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 min-w-0 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  {(['all', 'critical', 'high', 'medium', 'low', 'informational'] as const).map((sev) => (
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
                        <div className="min-w-0 break-words">
                          <div className="flex flex-wrap items-center gap-2">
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

            <div className="lg:col-span-5 min-w-0">
              {selectedFinding ? (
                <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-4 lg:sticky lg:top-24">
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
                navigate('findings');
              }
            }}
          />
        )}

        {/* TAB 5: TIMELINE & NORMALIZED INSPECTOR */}
        {activeTab === 'timeline' && investigation && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-6 min-w-0 space-y-2">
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

            <div className="lg:col-span-6 min-w-0">
              {investigation.timeline[selectedEventIdx] && (
                <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-3 lg:sticky lg:top-24">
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
    </div>
  );
}

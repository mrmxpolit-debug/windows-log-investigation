import { useCallback, useEffect, useState } from 'react';
import { ForensicWorkspace } from './ForensicWorkspace';
import {FileText,RefreshCw,ShieldCheck,Upload,Download,ArrowLeft} from 'lucide-react';

type SavedCase = {
  id:string; name:string; created:string; bytes:number; sha256:string; error?:string;
  events_valid:number; events_malformed:number; findings:number; correlations:number; links:number;
};
export type RequestApi = (url:string, options?:RequestInit)=>Promise<Response>;

export function CaseStore({api,role}:{api:RequestApi;role:string}) {
  const [cases,setCases] = useState<SavedCase[]>([]);
  const [next,setNext] = useState<string|null>(null);
  const [busy,setBusy] = useState(false);
  const [message,setMessage] = useState('');
  const [metrics,setMetrics] = useState<Record<string,number>>({});
  const [expected,setExpected] = useState('');
  const [selected,setSelected] = useState<string|null>(null);
  const refresh = useCallback(async (cursor='')=>{
    const status = await api('/api/metrics');
    if (!status.ok) throw Error('Monitoring unavailable. Check your access.');
    setMetrics(await status.json());
    if (role==='monitor') {
      const [storage,health,audit] = await Promise.all([api('/api/storage'),api('/api/health'),api('/api/audit')]);
      const {freeBytes,cases} = await storage.json();
      const auditState=await audit.json();
      setMetrics(old=>({...old,freeBytes,cases,storageStatus:storage.status,ruleStatus:health.status,auditStatus:audit.status,auditEntries:auditState.entries??0}));
      return;
    }
    const response = await api('/api/cases?after='+cursor);
    if (!response.ok) throw Error('Unable to load cases');
    const page: {cases:SavedCase[];next:string|null} = await response.json();
    setCases(old=>(cursor?[...old,...page.cases]:page.cases).sort((a,b)=>(b.created||'').localeCompare(a.created||'')));
    setNext(page.next);
  },[api,role]);
  useEffect(()=>{
    const check = () => { void refresh().catch(e=>setMessage(e.message)); };
    check();
    if (role==='monitor') {
      const timer = setInterval(check,15000);
      return ()=>clearInterval(timer);
    }
  },[refresh,role]);

  async function task(fn:()=>Promise<void>) {
    setBusy(true);
    setMessage('');
    try { await fn(); } catch(e) { setMessage((e as Error).message); }
    finally { setBusy(false); }
  }
  async function store(file:File) {
    const xml = file.name.toLowerCase().endsWith('.xml');
    const headers:Record<string,string> = {'Content-Type':xml?'application/xml':'application/x-ndjson'};
    if (expected.trim()) headers['X-Evidence-SHA256']=expected.trim();
    const response = await api('/api/cases?name='+encodeURIComponent(file.name),{method:'POST',headers,body:file});
    const record = await response.json();
    if (!response.ok) throw Error(record.error);
    await refresh();
    setCases(old=>[record,...old.filter(x=>x.id!==record.id)]);
    setExpected('');
    setSelected(record.id);
    setMessage('Saved '+record.name+' · '+record.events_valid+' valid records · '+record.events_malformed+' rejected');
  }
  async function read(item:SavedCase,part:string) {
    const response = await api('/api/cases/'+item.id+'/'+part);
    if (!response.ok) throw Error((await response.json()).error);
    if (part==='verify') {
      setMessage('Verified input and results for '+item.name);
      return;
    }
    const link = document.createElement('a');
    link.href = URL.createObjectURL(await response.blob());
    link.download = item.id+(part==='input'?'.original':'.results.jsonl');
    link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),30000);
  }
  const button='wli-secondary';
  const selectedCase=cases.find(item=>item.id===selected);
  const stat=(label:string,value:string|number,detail:string)=><article className="wli-stat"><span>{label}</span><strong>{value}</strong><small>{detail}</small></article>;
  const metricState=(key:string)=>metrics[key]===undefined?'Not checked':metrics[key]===200?'Healthy':'Attention';
  return <section className="wli-case-store space-y-5 text-slate-100">
    <div className="wli-context-bar"><div className="flex flex-wrap gap-3 items-center">
      <span className="wli-chip">{metrics.active??'—'} active</span><span className="wli-chip">{metrics.stored??'—'} saved since restart</span>
      <span className={'wli-chip '+((metrics.integrityFailures??0)>0?'wli-warning':'')}>{metrics.integrityFailures??'—'} integrity failures</span>
    </div><button className={button} disabled={busy} onClick={()=>task(()=>refresh())}><RefreshCw size={15}/> Refresh</button></div>
    {role==='monitor'&&<div className="space-y-4">
      <div className="wli-stat-grid">{stat('Storage',metricState('storageStatus'),'Verified storage health')}
        {stat('Detection rules',metricState('ruleStatus'),'Service rule health')}
        {stat('Signed audit',metricState('auditStatus'),metrics.auditEntries===undefined?'Awaiting response':metrics.auditEntries+' audit entries')}
        {stat('Saved cases',metrics.cases??'—','Available case count')}</div>
      <details className="wli-card wli-disclosure p-4"><summary>Detailed service diagnostics</summary><pre className="mt-3 text-xs overflow-x-auto">{JSON.stringify(metrics,null,2)}</pre></details>
    </div>}
    {role==='analyst'&&<section className="wli-card p-5 space-y-4">
      <div className="flex gap-3 items-start"><div className="wli-brand-icon"><Upload size={19}/></div><div><h2 className="text-lg font-semibold">Create a saved investigation</h2>
        <p className="text-sm text-slate-400 mt-1">Save original bytes and verified analysis results on this server. One normalized JSONL file up to 128 MiB or XML up to 10 MiB. Maximum 200,000 records.</p></div></div>
      <div className="grid gap-3 md:grid-cols-[1fr_auto] md:items-end">
        <label className="text-sm font-medium">Expected SHA-256 (optional)<input placeholder="Paste the expected digest, if available" aria-label="Expected SHA-256" value={expected} onChange={e=>setExpected(e.target.value)} className="wli-input block w-full p-3 mt-2 font-mono text-xs"/></label>
        <label className={'wli-primary cursor-pointer '+(busy?'opacity-50':'')}><Upload size={16}/> Save and analyze
          <input className="sr-only" type="file" disabled={busy} accept=".xml,.jsonl,.ndjson" onChange={e=>{
            const file=e.target.files?.[0];e.target.value='';if(file)void task(()=>store(file));
          }}/></label>
      </div>
    </section>}
    <div role="status" className={message||busy?'wli-context-bar text-sm text-cyan-200':'sr-only'}>{busy?'Working…':message}</div>
    {role!=='monitor'&&<section className="wli-card p-5 space-y-4">
      {selectedCase?<div className="space-y-4">
        <button type="button" onClick={()=>setSelected(null)} className="wli-secondary"><ArrowLeft size={15}/> Back to case history</button>
        <div className="wli-subcard p-4 min-w-0">
          <h2 className="text-lg font-semibold break-all">{selectedCase.name}</h2>
          <p className="text-xs text-slate-400 mt-1">{selectedCase.created} · {selectedCase.bytes} bytes</p>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2 mt-3">{[['Valid events',selectedCase.events_valid],['Rejected',selectedCase.events_malformed],['Findings',selectedCase.findings],['Correlations',selectedCase.correlations]].map(([label,value])=><div className="wli-subcard p-3" key={label}><p className="text-xs text-slate-400">{label}</p><strong className="text-lg">{value}</strong></div>)}</div>
          <div className="mt-3"><button className="wli-secondary" disabled={busy} onClick={()=>task(()=>read(selectedCase,'verify'))}><ShieldCheck size={16}/> Verify integrity</button></div>
          <details className="wli-disclosure mt-3"><summary>Evidence digest & downloads</summary>
            <p className="font-mono break-all text-xs text-slate-300 mt-3">SHA-256 {selectedCase.sha256}</p>
            <div className="flex flex-wrap gap-2 mt-3">{['input','results'].map(part=><button className={button} key={part} disabled={busy} onClick={()=>task(()=>read(selectedCase,part))}><Download size={14}/> {part==='input'?'Download original input':'Download analysis results'}</button>)}</div>
          </details>
        </div>
        <ForensicWorkspace key={selectedCase.id} api={api} role={role} id={selectedCase.id}/>
      </div>:<div className="space-y-4">
        <div className="flex items-center justify-between gap-3"><div><h2 className="text-lg font-semibold">Case history</h2><p className="text-sm text-slate-400">{cases.length} loaded · choose a saved case to review evidence and notes.</p></div><FileText className="text-cyan-300 w-5 h-5"/></div>
        {cases.length===0&&<div className="wli-subcard p-8 text-center"><h3 className="font-semibold">No saved investigations</h3><p className="text-sm text-slate-400 mt-2">{role==='analyst'?'Use Save and analyze to add your first evidence file.':'No saved case is available for review.'}</p></div>}
        {cases.map(item=><article key={item.id} className="wli-subcard p-4">
          {item.error?<p className="text-rose-300 break-all">{item.id} · {item.error}</p>:<div className="flex flex-wrap lg:flex-nowrap items-center justify-between gap-4">
            <div className="min-w-0 flex-1"><h3 className="font-semibold text-slate-100 break-all">{item.name}</h3><p className="text-xs text-slate-400 mt-1">{item.created} · {item.bytes} bytes</p>
              <div className="flex flex-wrap gap-2 mt-3"><span className="wli-chip">{item.events_valid} valid</span><span className="wli-chip">{item.findings} findings</span><span className="wli-chip">{item.correlations} correlations</span><span className="wli-chip">{item.links} links</span>{item.events_malformed>0&&<span className="wli-chip wli-warning">{item.events_malformed} rejected</span>}</div>
            </div><button className="wli-primary" onClick={()=>setSelected(item.id)}>Open investigation</button>
          </div>}
        </article>)}
        {next&&<button className={button} disabled={busy} onClick={()=>task(()=>refresh(next))}>Load more</button>}
      </div>}
    </section>}
  </section>;
}

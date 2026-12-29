import {useEffect,useState} from 'react';
import {Clock,FileText,ShieldAlert,Layers,Download,RefreshCw} from 'lucide-react';
import type {RequestApi} from './CaseStore';

type Entry = {at:string;role:string;actor?:string;kind:string;text:string;findingId?:string;disposition?:string};
type Workspace = {revision:number;status:string;entries:Entry[]};
type Stats = {read:number;valid:number;rejected:number;firstUtc:string|null;lastUtc:string|null;
  unknownTime:number;channels:[string,number][];eventIds:[string,number][];topSids:[string,number][];topProcesses:[string,number][];hoursUtc:[string,number][]};
type EventRow={timestampUtc:string|null;eventId:string|null;recordId:string|null;channel:string|null;computer:string|null;sourceFile:string;sourceSha256:string};
type Finding={id:string;ruleId:string;title:string;severity:string;confidence:string;sourceComputer:string|null;references:{sourceFile:string|null;sourceSha256:string|null;eventId:string|null;recordId:string|null}[];referenceCount:number;review:Entry|null};
type Page<T>={total:number;items:T[];next:number|null};
type Report = {statistics:Stats;limitations:string[];analysis:{findings:number;correlations:number;reconstructionLinks:number}};

export function ForensicWorkspace({api,role,id}:{api:RequestApi;role:string;id:string}){
  const [workspace,setWorkspace]=useState<Workspace|null>(null);
  const [tab,setTab]=useState<'summary'|'timeline'|'findings'|'history'>('summary');
  const [report,setReport]=useState<Report|null>(null);
  const [text,setText]=useState('');
  const [kind,setKind]=useState('note');
  const [status,setStatus]=useState('open');
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [events,setEvents]=useState<Page<EventRow>|null>(null);
  const [findings,setFindings]=useState<Page<Finding>|null>(null);
  const [filters,setFilters]=useState({channel:'',eventId:'',host:'',from:'',to:''});
  const [severity,setSeverity]=useState('');
  const [reviewId,setReviewId]=useState('');
  const [disposition,setDisposition]=useState('needs_review');
  const [reason,setReason]=useState('');
  const path='/api/cases/'+encodeURIComponent(id);
  async function refresh(){
    const response=await api(path+'/workspace');
    if(!response.ok)throw Error('Workspace unavailable');
    const body=await response.json();
    setWorkspace(body);setStatus(body.status);
  }
  useEffect(()=>{
    let active=true;
    void api(path+'/workspace').then(async response=>{
      if(!response.ok)throw Error('Workspace unavailable');
      const body=await response.json();
      if(active){setWorkspace(body);setStatus(body.status);}
    }).catch(e=>{if(active)setError(e.message);});
    return()=>{active=false;};
  },[api,path]);
  async function run(fn:()=>Promise<void>){
    setBusy(true);setError('');
    try{await fn();}catch(e){setError((e as Error).message);}finally{setBusy(false);}
  }
  async function add(){
    if(!workspace)return;
    const response=await api(path+'/workspace',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({revision:workspace.revision,kind,text:kind==='status'?status:text})});
    const body=await response.json();
    if(!response.ok)throw Error(body.error||'Unable to save entry');
    setWorkspace(body);setText('');setStatus(body.status);setReport(null);
  }
  async function generate(download:boolean){
    const response=await api(path+'/report'+(download?'?format=text':''));
    if(!response.ok)throw Error((await response.json()).error||'Report unavailable');
    if(!download){setReport(await response.json());setTab('summary');return;}
    const link=document.createElement('a');
    link.href=URL.createObjectURL(await response.blob());
    link.download=id+'.forensic-report.txt';link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),30000);
  }
  async function timeline(offset=0){
    const query=new URLSearchParams({offset:String(offset)});
    for(const [key,value] of Object.entries(filters))if(value.trim())query.set(key,value.trim());
    const response=await api(path+'/timeline?'+query);
    if(!response.ok)throw Error((await response.json()).error||'Timeline unavailable');
    setEvents(await response.json());
  }
  async function loadFindings(offset=0){
    const query=new URLSearchParams({offset:String(offset)});
    if(severity)query.set('severity',severity);
    const response=await api(path+'/findings?'+query);
    if(!response.ok)throw Error((await response.json()).error||'Findings unavailable');
    setFindings(await response.json());
  }
  async function saveDisposition(){
    if(!workspace)return;
    const response=await api(path+'/workspace',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({revision:workspace.revision,kind:'disposition',findingId:reviewId,disposition,text:reason})});
    const body=await response.json();if(!response.ok)throw Error(body.error||'Review not saved');
    setWorkspace(body);setReviewId('');setReason('');setReport(null);await loadFindings();
  }
  const input='wli-input w-full p-2.5 text-sm';
  const button='wli-secondary';
  const tabs=[{id:'summary',label:'Case summary',icon:FileText},{id:'timeline',label:'Timeline',icon:Clock},
    {id:'findings',label:'Findings & review',icon:ShieldAlert},{id:'history',label:'Notes & custody',icon:Layers}] as const;
  const fields={channel:'Event channel',eventId:'Event ID',host:'Computer / host',from:'Start (UTC ISO 8601)',to:'End (UTC ISO 8601)'};
  return <section className="wli-subcard p-4 sm:p-5 space-y-4">
    <header className="flex gap-3 flex-wrap items-start justify-between">
      <div><h3 className="text-lg font-semibold">Forensic investigation workspace</h3>
        <p className="text-xs text-slate-400 mt-1">Workspace actions never alter original evidence. Analyst statements are stored separately from original records.</p></div>
      <div className="flex flex-wrap gap-2">
        <button className={button} disabled={busy} onClick={()=>run(refresh)}><RefreshCw size={14}/> Reload</button>
        <button className={button} disabled={busy} onClick={()=>run(()=>generate(true))}><Download size={14}/> Download forensic report</button>
      </div>
    </header>
    <p role="status" className="wli-context-bar text-sm">{busy?'Working…':workspace?'Status: '+workspace.status+' · Revision '+workspace.revision:'Loading workspace…'}</p>
    {error&&<p role="alert" className="wli-alert">{error}</p>}
    <nav aria-label="Case workspace sections" className="flex flex-wrap gap-2 border-b border-slate-700 pb-3">
      {tabs.map(item=><button key={item.id} type="button" aria-current={tab===item.id?'page':undefined}
        onClick={()=>setTab(item.id)} className={'wli-toggle '+(tab===item.id?'is-active':'')}><item.icon size={15}/>{item.label}</button>)}
    </nav>
    {tab==='summary'&&<div className="space-y-4">
      <div className="flex flex-wrap gap-3 items-center justify-between"><div><h4 className="font-semibold">Verified evidence summary</h4>
        <p className="text-sm text-slate-400">Generate a report directly from the verified evidence and current decisions.</p></div>
        <button className="wli-primary" disabled={busy} onClick={()=>run(()=>generate(false))}>Analyze evidence</button></div>
      {!report&&<div className="wli-card p-6 text-center text-slate-400 text-sm">No report generated for the current workspace revision.</div>}
      {report&&<div className="space-y-4">
        <div className="wli-stat-grid">{[['Valid records',report.statistics.valid],['Rejected',report.statistics.rejected],['Findings',report.analysis.findings],['Relationships',report.analysis.correlations]].map(([label,value])=><article className="wli-stat" key={label}><span>{label}</span><strong>{value}</strong></article>)}</div>
        <div className="wli-card p-3 text-sm"><p>UTC range: {report.statistics.firstUtc??'Unknown'} to {report.statistics.lastUtc??'Unknown'}</p>
          <p className="text-xs text-slate-400 mt-1">{report.statistics.unknownTime} unknown timestamps · {report.analysis.reconstructionLinks} reconstruction links</p></div>
        <div className="grid sm:grid-cols-2 gap-3">
          {([['Channels',report.statistics.channels],['Event IDs',report.statistics.eventIds],['Top users (SID)',report.statistics.topSids],['Top processes',report.statistics.topProcesses],['UTC hours',report.statistics.hoursUtc]] as [string,[string,number][]][]).map(([label,rows])=><details key={label} className="wli-disclosure">
            <summary>{label}</summary><div className="space-y-2 mt-3">{rows.slice(0,25).map(([name,count])=><div key={name} className="flex justify-between gap-2 text-sm"><span className="break-all">{name}</span><span>{count}</span></div>)}</div>
            {rows.length>25&&<p className="text-xs text-slate-400 mt-2">First 25 shown; download the complete report.</p>}</details>)}
        </div>
        <div className="wli-disclosure"><h5 className="font-semibold mb-2">Report limitations</h5><ul className="text-xs text-slate-300 list-disc pl-4 space-y-1">{report.limitations.map(x=><li key={x}>{x}</li>)}</ul></div>
      </div>}
    </div>}
    {tab==='timeline'&&<section className="space-y-4">
      <h4 className="font-semibold">Search a verified evidence timeline</h4><p className="text-sm text-slate-400">Filter verified records. Leave filters blank to browse all events.</p>
      <form className="grid sm:grid-cols-2 gap-3" onSubmit={e=>{e.preventDefault();void run(()=>timeline());}}>
        {Object.entries(filters).map(([key,value])=><label className="text-sm font-medium" key={key}>{fields[key as keyof typeof fields]}
          <input className={input+' mt-1'} value={value} maxLength={256} onChange={e=>setFilters(old=>({...old,[key]:e.target.value}))}
            placeholder={key==='from'||key==='to'?'2026-01-01T00:00:00Z':''}/></label>)}
        <div className="sm:col-span-2"><button className="wli-primary" disabled={busy}>Search timeline</button></div>
      </form>
      {events&&<div className="space-y-3"><p className="wli-chip">{events.total} matching events</p>
        {events.items.map((e,i)=><article key={i} className="wli-card p-3 space-y-1 break-all">
          <p className="text-sm font-medium">{e.timestampUtc??'Unknown time'} · Event {e.eventId??'Unknown'} · {e.computer??'Unknown host'}</p>
          <p className="text-xs text-slate-400">{e.channel} · record {e.recordId} · {e.sourceFile}</p>
          <details><summary className="text-xs text-cyan-200">Source SHA-256</summary><code className="block text-xs">{e.sourceSha256}</code></details>
        </article>)}
        {events.next!==null&&<button className={button} disabled={busy} onClick={()=>run(()=>timeline(events.next!))}>Next timeline page</button>}
      </div>}
    </section>}
    {tab==='findings'&&<section className="space-y-4">
      <h4 className="font-semibold">Verified findings and review</h4><p className="text-sm text-slate-400">Record analyst dispositions with reasons. A rule match is an investigation lead.</p>
      <div className="flex flex-wrap gap-3 items-end"><label className="text-sm font-medium">Severity<select className="wli-input block p-2 mt-1" value={severity} onChange={e=>setSeverity(e.target.value)}>
        {['','critical','high','medium','low','informational'].map(x=><option key={x} value={x}>{x||'All severities'}</option>)}
      </select></label><button className="wli-primary" disabled={busy} onClick={()=>run(()=>loadFindings())}>Load findings</button></div>
      {findings&&<div className="space-y-3"><p className="wli-chip">{findings.total} findings</p>{findings.items.map(f=><article key={f.id} className="wli-card p-4 space-y-2 break-words">
        <div className="flex justify-between flex-wrap gap-2"><h5 className="font-semibold">{f.title}</h5><span className="wli-chip">{f.severity} · {f.confidence}</span></div>
        <p className="text-xs text-slate-400">{f.ruleId} · {f.review?.disposition??'Unreviewed'} · {f.id}</p>
        <details className="wli-disclosure"><summary>{f.referenceCount} evidence references</summary>{f.references.map((r,i)=><p key={i} className="text-xs break-all mt-2">{r.sourceFile} · {r.sourceSha256} · record {r.recordId} · event {r.eventId}</p>)}</details>
        {role==='analyst'&&<button className={button} disabled={busy} onClick={()=>{setReviewId(f.id);setReason('');}}>Record disposition</button>}
      </article>)}
      {findings.next!==null&&<button className={button} disabled={busy} onClick={()=>run(()=>loadFindings(findings.next!))}>Next findings page</button>}</div>}
      {reviewId&&workspace&&<form className="wli-card p-4 space-y-3" onSubmit={e=>{e.preventDefault();void run(saveDisposition);}}>
        <p className="text-sm font-semibold break-all">Reviewing {reviewId}</p><label className="block text-sm">Disposition <select className="wli-input p-2 mt-1" value={disposition} onChange={e=>setDisposition(e.target.value)}>
          {['unreviewed','confirmed','false_positive','needs_review'].map(x=><option key={x}>{x}</option>)}
        </select></label><label className="block text-sm">Reason<textarea className={input+' mt-1'} value={reason} onChange={e=>setReason(e.target.value)} maxLength={2000} required/></label>
        <div className="flex flex-wrap gap-2"><button className="wli-primary" disabled={busy||!reason.trim()}>Save signed disposition</button><button type="button" className={button} onClick={()=>setReviewId('')}>Cancel</button></div>
      </form>}
    </section>}
    {tab==='history'&&<section className="space-y-4">
      <h4 className="font-semibold">Notes, custody and history</h4><p className="text-sm text-slate-400">Record analyst statements and case status, with signed revision history.</p>
      {role==='analyst'&&workspace&&<form className="wli-card p-4 space-y-3" onSubmit={e=>{e.preventDefault();void run(add);}}>
        <label className="text-sm font-medium">Entry type <select className="wli-input block p-2 mt-1" value={kind} onChange={e=>setKind(e.target.value)}>
          <option value="note">Investigation note</option><option value="custody">Custody declaration</option><option value="status">Case status</option></select></label>
        {kind==='status'?<label className="block text-sm">New status <select value={status} onChange={e=>setStatus(e.target.value)} className="wli-input block p-2 mt-1">
          <option value="open">Open</option><option value="review">Ready for review</option><option value="closed">Closed</option></select></label>:
        <label className="block text-sm">Entry text<textarea required maxLength={2000} value={text} onChange={e=>setText(e.target.value)} className={input+' mt-1'} rows={3}/></label>}
        <button className="wli-primary" disabled={busy||kind!=='status'&&!text.trim()}>Add entry</button>
      </form>}
      {workspace&&<div className="space-y-3"><p className="wli-chip">Investigation history ({workspace.entries.length})</p>
        {workspace.entries.length===0&&<p className="text-sm text-slate-400">No analyst statements recorded yet.</p>}
        {workspace.entries.map((entry,index)=><article key={index} className="wli-card p-3 space-y-1">
          <p className="text-xs text-slate-400">{entry.at} · {entry.role} · {entry.actor??'shared role'} · {entry.kind} {entry.disposition&&('· '+entry.disposition+' · '+entry.findingId)}</p><p className="whitespace-pre-wrap break-words text-sm">{entry.text}</p>
        </article>)}</div>}
    </section>}
  </section>;
}

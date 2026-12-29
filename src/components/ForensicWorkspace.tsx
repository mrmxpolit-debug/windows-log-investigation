import {useEffect,useState} from 'react';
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
    if(!download){setReport(await response.json());return;}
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
  const input='w-full rounded bg-slate-800 p-2 text-xs';
  const button='rounded border border-slate-600 px-3 py-2 text-xs text-cyan-200 disabled:opacity-50';
  return <section className="border border-slate-700 rounded-xl bg-slate-950 p-4 space-y-3">
    <header className="flex gap-2 flex-wrap items-center">
      <h3 className="font-semibold mr-auto">Forensic investigation workspace</h3>
      <button className={button} disabled={busy} onClick={()=>run(refresh)}>Reload workspace</button>
      <button className={button} disabled={busy} onClick={()=>run(()=>generate(false))}>Analyze evidence</button>
      <button className={button} disabled={busy} onClick={()=>run(()=>generate(true))}>Download forensic report</button>
    </header>
    <p className="text-xs text-slate-300">Verified evidence stays immutable. Notes and custody declarations are separate analyst statements, not verified identities.</p>
    <p role="status" className="text-xs text-cyan-200">{busy?'Working…':workspace?'Status: '+workspace.status+' · Revision '+workspace.revision:'Loading workspace…'}</p>
    {error&&<p role="alert" className="text-rose-300">{error}</p>}
    {role==='analyst'&&workspace&&<form className="space-y-2" onSubmit={e=>{e.preventDefault();void run(add);}}>
      <label className="text-xs">Entry type <select className="bg-slate-800 p-2 rounded" value={kind} onChange={e=>setKind(e.target.value)}>
        <option value="note">Investigation note</option><option value="custody">Custody declaration</option><option value="status">Case status</option>
      </select></label>
      {kind==='status'?<label className="block text-xs">New status <select value={status} onChange={e=>setStatus(e.target.value)} className="bg-slate-800 p-2 rounded">
        <option value="open">Open</option><option value="review">Ready for review</option><option value="closed">Closed</option></select></label>:
      <label className="block text-xs">Entry text<textarea required maxLength={2000} value={text} onChange={e=>setText(e.target.value)} className="block w-full rounded bg-slate-800 p-2 mt-1" rows={3}/></label>}
      <button className={button} disabled={busy||kind!=='status'&&!text.trim()}>Add entry</button>
    </form>}
    {workspace&&<details><summary>Investigation history ({workspace.entries.length})</summary>
      {workspace.entries.map((entry,index)=><article key={index} className="border-t border-slate-700 py-2">
        <p className="text-xs text-slate-400">{entry.at} · {entry.role} · {entry.actor??'shared role'} · {entry.kind} {entry.disposition&&('· '+entry.disposition+' · '+entry.findingId)}</p><p className="whitespace-pre-wrap break-words">{entry.text}</p>
      </article>)}</details>}
    <details className="space-y-2"><summary className="font-semibold">Search a verified evidence timeline</summary>
      <form className="grid sm:grid-cols-2 gap-2" onSubmit={e=>{e.preventDefault();void run(()=>timeline());}}>
        {Object.entries(filters).map(([key,value])=><label className="text-xs" key={key}>{key} {key==='from'||key==='to'?'(UTC ISO 8601)':''}
          <input className={input} value={value} maxLength={256} onChange={e=>setFilters(old=>({...old,[key]:e.target.value}))}
            placeholder={key==='from'||key==='to'?'2026-01-01T00:00:00Z':''}/></label>)}
        <button className={button} disabled={busy}>Search timeline</button>
      </form>
      {events&&<div className="space-y-2"><p>{events.total} matching events</p>
        {events.items.map((e,i)=><article key={i} className="border-t border-slate-700 pt-2 break-all">
          <p>{e.timestampUtc??'Unknown time'} · {e.eventId??'Unknown event'} · {e.computer??'Unknown host'}</p>
          <p className="text-xs">{e.channel} · record {e.recordId} · {e.sourceFile}</p><p className="text-xs font-mono">{e.sourceSha256}</p>
        </article>)}
        {events.next!==null&&<button className={button} disabled={busy} onClick={()=>run(()=>timeline(events.next!))}>Next timeline page</button>}
      </div>}
    </details>
    <details className="space-y-2"><summary className="font-semibold">Verified findings and review</summary>
      <div className="flex gap-2 items-center"><label className="text-xs">Severity <select className="rounded bg-slate-800 p-2" value={severity} onChange={e=>setSeverity(e.target.value)}>
        {['','critical','high','medium','low','informational'].map(x=><option key={x} value={x}>{x||'All'}</option>)}
      </select></label><button className={button} disabled={busy} onClick={()=>run(()=>loadFindings())}>Load findings</button></div>
      {findings&&<div className="space-y-2"><p>{findings.total} findings</p>{findings.items.map(f=><article key={f.id} className="border-t border-slate-700 pt-2 break-all">
        <p>{f.title} · {f.severity} · {f.confidence} · {f.ruleId}</p>
        <p className="text-xs">{f.review?.disposition??'Unreviewed'} · {f.id}</p>
        <details><summary>{f.referenceCount} evidence references</summary>{f.references.map((r,i)=><p key={i} className="text-xs">{r.sourceFile} · {r.sourceSha256} · record {r.recordId} · event {r.eventId}</p>)}</details>
        {role==='analyst'&&<button className={button} onClick={()=>{setReviewId(f.id);setReason('');}}>Record disposition</button>}
      </article>)}
      {findings.next!==null&&<button className={button} disabled={busy} onClick={()=>run(()=>loadFindings(findings.next!))}>Next findings page</button>}
      </div>}
      {reviewId&&workspace&&<form className="space-y-2 rounded border border-slate-700 p-3" onSubmit={e=>{e.preventDefault();void run(saveDisposition);}}>
        <p>Reviewing {reviewId}</p><label className="text-xs">Disposition <select className="bg-slate-800 rounded p-2" value={disposition} onChange={e=>setDisposition(e.target.value)}>
          {['unreviewed','confirmed','false_positive','needs_review'].map(x=><option key={x}>{x}</option>)}
        </select></label><label className="block text-xs">Reason<textarea className={input} value={reason} onChange={e=>setReason(e.target.value)} maxLength={2000} required/></label>
        <button className={button} disabled={busy||!reason.trim()}>Save signed disposition</button>
        <button type="button" className={button} onClick={()=>setReviewId('')}>Cancel</button>
      </form>}
    </details>
    {report&&<div className="space-y-3">
      <h4 className="font-semibold">Verified evidence summary</h4>
      <p>{report.statistics.valid} valid · {report.statistics.rejected} rejected · {report.analysis.findings} findings · {report.analysis.correlations} correlations · {report.analysis.reconstructionLinks} links</p>
      <p>UTC range: {report.statistics.firstUtc??'Unknown'} to {report.statistics.lastUtc??'Unknown'} ({report.statistics.unknownTime} unknown timestamps)</p>
      <div className="grid sm:grid-cols-2 gap-3">
      {([['Channels',report.statistics.channels],['Event IDs',report.statistics.eventIds],['Top users (SID)',report.statistics.topSids],['Top processes',report.statistics.topProcesses],['UTC hours',report.statistics.hoursUtc]] as [string,[string,number][]][]).map(([label,rows])=><details key={label} className="rounded bg-slate-900 p-2">
        <summary>{label}</summary>{rows.slice(0,25).map(([name,count])=><div key={name} className="flex justify-between gap-2"><span className="break-all">{name}</span><span>{count}</span></div>)}
        {rows.length>25&&<p className="text-xs">First 25 shown; download the report for all listed values.</p>}
      </details>)}
      </div>
      <ul className="text-xs text-slate-300 list-disc pl-4">{report.limitations.map(x=><li key={x}>{x}</li>)}</ul>
    </div>}
  </section>;
}

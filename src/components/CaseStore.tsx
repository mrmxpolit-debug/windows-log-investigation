import { useCallback, useEffect, useState } from 'react';
import { ForensicWorkspace } from './ForensicWorkspace';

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
  const button = 'rounded border border-slate-600 px-3 py-1 text-xs text-cyan-200 disabled:opacity-50';
  return <section className="rounded-xl border border-slate-700 bg-slate-900 p-4 text-slate-100 space-y-3">
    <div className="flex flex-wrap gap-3 items-center">
      <strong className="mr-auto">{role==='monitor'?'Service monitoring':'Saved investigations'}</strong>
      <span className="text-xs text-slate-300">{metrics.active??0} active · {metrics.stored??0} saved since restart · {metrics.integrityFailures??0} integrity failures</span>
      <button className={button} disabled={busy} onClick={()=>task(()=>refresh())}>Refresh</button>
    </div>
    {role==='monitor' && <pre>{JSON.stringify(metrics,null,2)}</pre>}
    {role==='analyst' && <>
      <p className="text-xs text-slate-300">Save original bytes and results on this server. One normalized JSONL file up to 128 MiB or XML up to 10 MiB. Maximum 200,000 records. Temporary analysis remains available below.</p>
      <div className="flex flex-wrap gap-2">
        <input aria-label="Expected SHA-256" placeholder="Expected SHA-256 (optional)" value={expected} onChange={e=>setExpected(e.target.value)} className="flex-1 rounded bg-slate-950 p-2 font-mono text-xs"/>
        <label className={button+' cursor-pointer'}>Save and analyze
          <input hidden type="file" disabled={busy} accept=".xml,.jsonl,.ndjson" onChange={e=>{
            const file=e.target.files?.[0]; e.target.value=''; if(file) void task(()=>store(file));
          }}/>
        </label>
      </div>
    </>}
    <div role="status" className="text-sm text-cyan-200">{busy?'Working…':message}</div>
    {role!=='monitor' && <details open={role==='reviewer'}>
      <summary className="cursor-pointer text-sm">Case history ({cases.length} loaded)</summary>
      {cases.map(item=><article key={item.id} className="border-t border-slate-700 py-3 space-y-2 text-sm break-all">
        {item.error ? <p>{item.id} · {item.error}</p> : <>
          <strong>{item.name}</strong> · {item.created} · {item.bytes} bytes
          <p>{item.events_valid} valid · {item.events_malformed} rejected · {item.findings} findings · {item.correlations} correlations · {item.links} links</p>
          <p className="font-mono text-xs text-slate-300">SHA-256 {item.sha256}</p>
          <div className="flex flex-wrap gap-2"><button className={button} onClick={()=>setSelected(old=>old===item.id?null:item.id)}>{selected===item.id?'Close workspace':'Open investigation'}</button>{['verify','input','results'].map(part=>
            <button key={part} className={button} disabled={busy} onClick={()=>task(()=>read(item,part))}>
              {part==='verify'?'Verify integrity':'Download '+part}
            </button>)}</div>
          {selected===item.id&&<ForensicWorkspace key={item.id} api={api} role={role} id={item.id}/>}
        </>}
      </article>)}
      {next && <button className={button} disabled={busy} onClick={()=>task(()=>refresh(next))}>Load more</button>}
    </details>}
  </section>;
}

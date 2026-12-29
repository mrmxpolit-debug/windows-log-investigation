import { randomUUID } from 'node:crypto';
import { lstat, readFile, writeFile, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { json, type Express, type Response } from 'express';
import { hash, summarizeEvidence, scanEvents, summarizeEvent, compareEvents, scanFindings, parsePage, textFilter, dateFilter } from './forensicData.ts';
import type { Manifest, EventSummary, FindingSummary } from './forensicData.ts';

type Entry = {at:string;role:string;actor?:string;kind:'note'|'custody'|'status'|'disposition';text:string;findingId?:string;disposition?:'unreviewed'|'confirmed'|'false_positive'|'needs_review'};
type Workspace = {version:1;caseId:string;evidenceSha256:string;revision:number;status:'open'|'review'|'closed';entries:Entry[]};
type Options = {dir:string; manifest:(id:string)=>Promise<Manifest>; sign:(body:string)=>string;
  audit:(role:string,action:string,id:string,actor?:string)=>Promise<void>; mismatch:()=>never; fail:(res:Response,error:unknown)=>unknown};
const statuses = ['open','review','closed'] as const;
const dispositions=['unreviewed','confirmed','false_positive','needs_review'] as const;
function textReport(report:Record<string,any>){
  const out=['WLI & DFP FORENSIC REPORT','Case: '+report.caseId,'Evidence: '+JSON.stringify(report.evidence.name),
    'SHA-256: '+report.evidence.sha256,'Results SHA-256: '+report.evidence.resultsSha256,
    'Received: '+report.evidence.receivedAt,'Status: '+report.workspace.status+' (revision '+report.workspace.revision+')',
    '', 'EVIDENCE COUNTS',JSON.stringify(report.statistics,null,2),'','DETECTION LEADS',JSON.stringify(report.analysis,null,2),
    '', 'FINDING PREVIEW (full results available separately)',JSON.stringify(report.findingPreview,null,2),
    '', 'ANALYST STATEMENTS AND DISPOSITIONS',JSON.stringify(report.workspace.entries,null,2),
    '', 'LIMITATIONS',...report.limitations.map((x:string)=>'- '+x)];
  return out.join('\n')+'\n';
}
export function installForensics(app:Express,{dir,manifest,sign,audit,mismatch,fail}:Options) {
  // Single-writer per case. Separate authenticated metadata never changes evidence or results.
  const locks=new Set<string>();
  let reporting=false;
  const file=(id:string)=>join(dir,id,'workspace');
  async function load(record:Manifest):Promise<Workspace>{
    let text:string;
    try{const info=await lstat(file(record.id));if(!info.isFile()||info.size>5*1024*1024)return mismatch();text=await readFile(file(record.id),'utf8');}
    catch(e){if((e as NodeJS.ErrnoException).code!=='ENOENT')throw e;
      return {version:1,caseId:record.id,evidenceSha256:record.sha256,revision:0,status:'open',entries:[]};}
    const i=text.indexOf('\n'),body=text.slice(i+1);
    if(i!==64||sign('workspace-v1\n'+body)!==text.slice(0,i))return mismatch();
    const workspace=JSON.parse(body) as Workspace;
    if(workspace.version!==1||workspace.caseId!==record.id||workspace.evidenceSha256!==record.sha256||
       workspace.revision!==workspace.entries.length||!statuses.includes(workspace.status))return mismatch();
    return workspace;
  }
  app.get('/api/cases/:id/workspace',async(req,res)=>{
    try{res.json(await load(await manifest(req.params.id)));}catch(e){fail(res,e);}
  });
  app.post('/api/cases/:id/workspace',json({limit:'16kb'}),async(req,res)=>{
    const id=req.params.id;
    if(res.locals.role!=='analyst')return res.status(403).json({error:'Permission denied'});
    if(locks.has(id))return res.status(409).json({error:'Workspace busy; reload and retry'});
    locks.add(id);
    let temp:string|undefined;
    try{
      const record=await manifest(id),old=await load(record);
      const {revision,kind,text,findingId,disposition}=req.body??{};
      if(revision!==old.revision)return res.status(409).json({error:'Workspace changed; reload and retry'});
      if(!['note','custody','status','disposition'].includes(kind)||typeof text!=='string'||!text.trim()||text.length>2000||
         (kind==='status'&&!statuses.some(status=>status===text)))return res.status(400).json({error:'Invalid workspace entry'});
      if(old.entries.length>=500)return res.status(409).json({error:'Workspace entry limit reached'});
      if(kind==='disposition'){
        if(typeof findingId!=='string'||findingId.length>128||!dispositions.some(d=>d===disposition))
          return res.status(400).json({error:'Invalid finding disposition'});
        if(reporting)return res.status(503).json({error:'Evidence inspection busy'});
        reporting=true;
        try{
          let found=false;
          await scanEvents(join(dir,id,'input'),record,()=>{});
          await scanFindings(join(dir,id,'results'),record,f=>{if(f.id===findingId)found=true;});
          if(!found)return res.status(404).json({error:'Unknown verified finding'});
        }catch{return mismatch();}finally{reporting=false;}
      }
      const next:Workspace={...old,revision:old.revision+1,status:kind==='status'?text as Workspace['status']:old.status,
        entries:[...old.entries,{at:new Date().toISOString(),role:'analyst',actor:res.locals.actor,kind,text:text.trim(),...(kind==='disposition'?{findingId,disposition}:{})}]};
      const body=JSON.stringify(next);
      temp=file(id)+'.'+randomUUID()+'.tmp';
      await writeFile(temp,sign('workspace-v1\n'+body)+'\n'+body,{flag:'wx',mode:0o600,flush:true});
      await audit('analyst','workspace_'+kind,id,res.locals.actor);
      await rename(temp,file(id));temp=undefined;
      res.status(201).json(next);
    }catch(e){fail(res,e);}finally{if(temp)await rm(temp,{force:true}).catch(()=>{});locks.delete(id);}
  });
  app.get('/api/cases/:id/timeline',async(req,res)=>{
    let page,channel,eventId,host,from,to;
    try{page=parsePage(req.query);channel=textFilter(req.query,'channel');eventId=textFilter(req.query,'eventId');
      host=textFilter(req.query,'host');from=dateFilter(req.query,'from');to=dateFilter(req.query,'to');
      if(from&&to&&from>to)throw Error('Invalid date range');
    }catch(e){return res.status(400).json({error:(e as Error).message});}
    if(reporting)return res.status(503).json({error:'Evidence inspection busy'});
    reporting=true;
    try{
      const record=await manifest(req.params.id),items:EventSummary[]=[];
      try{
        await scanEvents(join(dir,record.id,'input'),record,event=>{
          const e=summarizeEvent(event);
          if(channel&&event.channel!==channel||eventId&&event.event_id!==eventId||host&&event.computer!==host)return;
          if(from&&(!e.timestampUtc||e.timestampUtc<from)||to&&(!e.timestampUtc||e.timestampUtc>to))return;
          items.push(e);
        });
        await scanFindings(join(dir,record.id,'results'),record,()=>{});
      }catch{return mismatch();}
      items.sort(compareEvents);
      await audit(res.locals.role,'forensic_timeline',record.id,res.locals.actor);
      res.json({total:items.length,items:items.slice(page.offset,page.offset+page.limit),next:page.offset+page.limit<items.length?page.offset+page.limit:null});
    }catch(e){fail(res,e);}finally{reporting=false;}
  });
  app.get('/api/cases/:id/findings',async(req,res)=>{
    let page,rule,severity;
    try{page=parsePage(req.query);rule=textFilter(req.query,'rule');severity=textFilter(req.query,'severity');}
    catch(e){return res.status(400).json({error:(e as Error).message});}
    if(reporting)return res.status(503).json({error:'Evidence inspection busy'});
    reporting=true;
    try{
      const record=await manifest(req.params.id),workspace=await load(record);
      let total=0;const items:FindingSummary[]=[];
      try{
        await scanEvents(join(dir,record.id,'input'),record,()=>{});
        await scanFindings(join(dir,record.id,'results'),record,f=>{
          if(rule&&f.ruleId!==rule||severity&&f.severity!==severity)return;
          if(total>=page.offset&&items.length<page.limit)items.push(f);total++;
        });
      }catch{return mismatch();}
      const review=new Map(workspace.entries.filter(x=>x.kind==='disposition').map(x=>[x.findingId,x]));
      await audit(res.locals.role,'forensic_findings',record.id,res.locals.actor);
      res.json({total,items:items.map(f=>({...f,review:review.get(f.id)??null})),next:page.offset+page.limit<total?page.offset+page.limit:null});
    }catch(e){fail(res,e);}finally{reporting=false;}
  });
  app.get('/api/cases/:id/report',async(req,res)=>{
    if(reporting)return res.status(503).set('Retry-After','5').json({error:'Report generation busy'});
    reporting=true;
    try{
      const record=await manifest(req.params.id),workspace=await load(record);
      let statistics,analysis;const findingPreview:FindingSummary[]=[];
      try{
        statistics=await summarizeEvidence(join(dir,record.id,'input'),record);
        analysis=await scanFindings(join(dir,record.id,'results'),record,f=>{if(findingPreview.length<50)findingPreview.push(f);});
      }catch{return mismatch();}
      const report={schema:'wli-forensic-report-v1',caseId:record.id,evidence:{name:record.name,format:record.format,
        receivedAt:record.created,bytes:record.bytes,sha256:record.sha256,expectedMatched:record.expectedMatched,
        resultsSha256:record.results_sha256},statistics,analysis,findingPreview,workspace,limitations:[
          'Original uploaded bytes and analysis result digests verified; embedded source hashes remain reported metadata.',
          'Findings and correlations are investigative leads, not proof of wrongdoing.',
          'Analyst notes and custody statements are user-entered, not independent identity or transfer verification.',
          'Top SID, host and process tables are limited to 25 entries. UTC bounds use millisecond precision.',
          'Finding preview contains at most 50 findings and 20 references each; full verified result records are downloadable. Display fields are limited to 256 characters.',
          'A signed workspace detects modification but not restoration or removal by a privileged storage administrator.'
        ]};
      await audit(res.locals.role,'forensic_report',record.id,res.locals.actor);
      const asText=req.query.format==='text';
      const body=asText?textReport(report):JSON.stringify(report,null,2)+'\n';
      res.set('X-Report-SHA256',hash(body));
      res.attachment(record.id+'.forensic-report.'+(asText?'txt':'json'));
      res.type(asText?'text/plain':'application/json').send(body);
    }catch(e){fail(res,e);}finally{reporting=false;}
  });
}

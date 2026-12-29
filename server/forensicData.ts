import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,readFile} from 'node:fs/promises';
import {normalizeEventXml,validateNormalizedEvent} from './normalizer.ts';
import type {NormalizedEvent,DetectionFinding} from './types.ts';

export type Manifest = {id:string;name:string;format:string;bytes:number;sha256:string;results_sha256:string;created:string;
  expectedMatched:boolean;result_bytes?:number;events_read:number;events_valid:number;events_malformed:number;findings:number;correlations:number;links:number};
export const hash=(v:Buffer|string)=>createHash('sha256').update(v).digest('hex');
const cmp=(a:string,b:string)=>a<b?-1:a>b?1:0;

// Hash the exact bytes consumed. Accumulate only the lines needed by analysis.
async function verifiedLines(path:string,expected:string,limit:number,consume:(line:string,oversized:boolean)=>void,skipLarge=false) {
  const decoder=new TextDecoder('utf-8',{fatal:true}),digest=createHash('sha256');
  let line='',overflow=false;
  function part(text:string,complete:boolean){
    if(!overflow){
      if(line.length+text.length>limit){
        if(!skipLarge)throw Error('Record exceeds analysis limit');
        line=(line+text.slice(0,64)).slice(0,64);overflow=true;
      }else line+=text;
    }
    if(complete){consume(line,overflow);line='';overflow=false;}
  }
  function chunk(text:string){
    const segments=text.split('\n');
    segments.forEach((segment,i)=>part(segment,i<segments.length-1));
  }
  for await(const bytes of createReadStream(path)){digest.update(bytes);chunk(decoder.decode(bytes,{stream:true}));}
  chunk(decoder.decode());if(line||overflow)part('',true);
  if(digest.digest('hex')!==expected)throw Error('Digest mismatch');
}

export async function scanEvents(path:string,record:Manifest,consume:(event:NormalizedEvent)=>void){
  const info=await lstat(path);if(!info.isFile()||info.size!==record.bytes||info.size>128*1024*1024)throw Error('Evidence size or file identity mismatch');
  let read=0,valid=0;
  function accept(value:unknown){
    if(++read>200000)throw Error('Record limit');
    const event=value as NormalizedEvent;
    if(validateNormalizedEvent(event).valid){valid++;consume(event);}
  }
  if(record.format==='xml'){
    const bytes=await readFile(path);
    if(bytes.length!==record.bytes||hash(bytes)!==record.sha256)throw Error('Evidence digest changed');
    normalizeEventXml(new TextDecoder('utf-8',{fatal:true}).decode(bytes),record.name,record.sha256).forEach(accept);
  }else if(record.format==='jsonl'){
    await verifiedLines(path,record.sha256,1048576,(line)=>{
      if(!line.trim())return;
      let value:unknown;
      try{value=JSON.parse(line);}catch{value=null;}
      accept(value);
    });
  }else throw Error('Unknown format');
  if(read!==record.events_read||valid!==record.events_valid)throw Error('Evidence count mismatch');
  return {read,valid,rejected:read-valid};
}
export type EventSummary={timestampUtc:string|null;eventId:string|null;recordId:string|null;channel:string|null;
  computer:string|null;userSid:string|null;process:string|null;sourceFile:string;sourceSha256:string};
const short=(s:string|null)=>s===null?null:s.slice(0,256);
export function summarizeEvent(e:NormalizedEvent):EventSummary{
  const time=e.timestamp_utc&&Number.isFinite(Date.parse(e.timestamp_utc))?new Date(e.timestamp_utc).toISOString():null;
  return {timestampUtc:time,eventId:short(e.event_id),recordId:short(e.record_id),channel:short(e.channel),
    computer:short(e.computer),userSid:short(e.user_sid),process:short(e.process_name),sourceFile:short(e.source_file)!,
    sourceSha256:e.source_sha256};
}
export function compareEvents(a:EventSummary,b:EventSummary){
  return cmp(a.timestampUtc??'~',b.timestampUtc??'~')||cmp(a.sourceSha256,b.sourceSha256)||
    cmp(a.sourceFile,b.sourceFile)||cmp(a.recordId??'',b.recordId??'')||cmp(a.eventId??'',b.eventId??'');
}
function count(map:Map<string,number>,value:string|null){const key=short(value)??'(unknown)';map.set(key,(map.get(key)??0)+1);}
const sorted=(map:Map<string,number>)=>[...map].sort((a,b)=>b[1]-a[1]||cmp(a[0],b[0]));

export async function summarizeEvidence(path:string,record:Manifest){
  const channels=new Map<string,number>(),eventIds=new Map<string,number>(),hours=new Map<string,number>(),
    sids=new Map<string,number>(),processes=new Map<string,number>(),sources=new Map<string,number>(),hosts=new Map<string,number>();
  let first:string|null=null,last:string|null=null,unknownTime=0;
  const earliest:EventSummary[]=[],latest:EventSummary[]=[];
  function preview(rows:EventSummary[],item:EventSummary,reverse=false){
    rows.push(item);rows.sort((a,b)=>reverse?-compareEvents(a,b):compareEvents(a,b));if(rows.length>10)rows.pop();
  }
  const counts=await scanEvents(path,record,e=>{
    count(channels,e.channel);count(eventIds,e.event_id);count(sids,e.user_sid);count(processes,e.process_name);
    count(sources,e.source_sha256);count(hosts,e.computer);
    const item=summarizeEvent(e),time=item.timestampUtc;
    if(time){count(hours,time.slice(11,13));if(first===null||time<first)first=time;if(last===null||time>last)last=time;
      preview(earliest,item);preview(latest,item,true);
    }else unknownTime++;
  });
  return {...counts,channels:sorted(channels),eventIds:sorted(eventIds),hoursUtc:sorted(hours),topSids:sorted(sids).slice(0,25),
    topProcesses:sorted(processes).slice(0,25),topHosts:sorted(hosts).slice(0,25),reportedSourceHashes:sources.size,
    firstUtc:first,lastUtc:last,unknownTime,timelinePreview:{earliest,latest:latest.reverse()}};
}
export type FindingSummary={id:string;ruleId:string;title:string;severity:string;confidence:string;sourceComputer:string|null;references:
  {sourceFile:string|null;sourceSha256:string|null;eventId:string|null;recordId:string|null}[];referenceCount:number};
export function summarizeFinding(f:DetectionFinding):FindingSummary{
  return {id:f.id,ruleId:f.rule_id,title:f.title,severity:f.severity,confidence:f.confidence,sourceComputer:f.source_computer,
    references:f.event_references.slice(0,20).map(r=>({sourceFile:short(r.source_file),sourceSha256:r.source_sha256,eventId:short(r.event_id),recordId:short(r.record_id)})),
    referenceCount:f.event_references.length};
}
export async function scanFindings(path:string,record:Manifest,consume:(f:FindingSummary)=>void){
  const info=await lstat(path);if(!info.isFile()||info.size>512*1024*1024||record.result_bytes!==undefined&&info.size!==record.result_bytes)throw Error('Result size or file identity mismatch');
  let findings=0,correlations=0,links=0;
  // Correlation rows can be large. We only need their kind; their complete bytes
  // are authenticated by the digest, and the full results remain downloadable.
  await verifiedLines(path,record.results_sha256,4*1024*1024,(line,oversized)=>{
    if(!line.trim())return;
    if(line.startsWith('{"kind":"finding",')){
      if(oversized)throw Error('Finding exceeds inspection limit');
      const {data}=JSON.parse(line) as {data:DetectionFinding};
      if(typeof data?.id!=='string'||!Array.isArray(data.event_references))throw Error('Invalid finding');
      findings++;consume(summarizeFinding(data));
    } else if(line.startsWith('{"kind":"correlation",'))correlations++;
    else if(line.startsWith('{"kind":"link",'))links++;
    else throw Error('Unexpected result row');
  },true);
  if(findings!==record.findings||correlations!==record.correlations||links!==record.links)throw Error('Result count mismatch');
  return {findings,correlations,reconstructionLinks:links};
}

export function parsePage(query:Record<string,unknown>){
  const num=(key:string,fallback:number,max:number)=>{
    const v=query[key];if(v===undefined)return fallback;
    if(typeof v!=='string'||!/^\d{1,6}$/.test(v)||Number(v)>max)throw Error('Invalid '+key);
    return Number(v);
  };
  const offset=num('offset',0,200000),limit=num('limit',50,100);
  if(!limit)throw Error('Invalid limit');
  return {offset,limit};
}
export function textFilter(query:Record<string,unknown>,key:string){
  const v=query[key];if(v===undefined||v==='')return undefined;
  if(typeof v!=='string'||v.length>256||/[\u0000-\u001f]/.test(v))throw Error('Invalid '+key);
  return v;
}
export function dateFilter(query:Record<string,unknown>,key:string){
  const v=textFilter(query,key);if(!v)return undefined;
  if(!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(v)||!Number.isFinite(Date.parse(v)))throw Error('Invalid '+key);
  return new Date(v).toISOString();
}

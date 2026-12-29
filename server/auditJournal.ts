import {createHash} from 'node:crypto';
import {existsSync,lstatSync,readFileSync,statSync,writeFileSync} from 'node:fs';
import {appendFile,rename,rm,writeFile} from 'node:fs/promises';
import {randomUUID} from 'node:crypto';
import {join} from 'node:path';

type Head={seq:number;mac:string;legacyBytes:number;legacySha256:string};
type Record={seq:number;previous:string;at:string;role:string;actor:string;action:string;id:string};
const MAX=64*1024*1024;
const sha=(b:Buffer)=>createHash('sha256').update(b).digest('hex');

export function installAuditJournal(dir:string,sign:(s:string)=>string){
  const legacy=join(dir,'audit.jsonl'),journal=join(dir,'audit.v2.jsonl'),headPath=join(dir,'audit.v2.head'),marker=join(dir,'audit.v2.initialized');
  const headMac=(body:string)=>sign('audit-head-v2\n'+body);
  const entryMac=(r:Record)=>sign('audit-entry-v2\n'+JSON.stringify(r));
  const readBounded=(path:string,optional=false)=>{
    if(optional&&!existsSync(path))return Buffer.alloc(0);
    if(!lstatSync(path).isFile())throw Error('Invalid audit storage item');
    if(statSync(path).size>MAX)throw Error('Audit capacity requires operator intervention');
    return readFileSync(path);
  };
  if(!existsSync(journal)&&!existsSync(headPath)){
    if(existsSync(marker))throw Error('Signed audit journal missing; restore a verified backup');
    const old=readBounded(legacy,true);
    const initial:Head={seq:0,mac:sign('audit-genesis-v2'),legacyBytes:old.length,legacySha256:sha(old)};
    const body=JSON.stringify(initial);
    writeFileSync(journal,'',{mode:0o600,flag:'wx',flush:true});
    writeFileSync(headPath,headMac(body)+'\n'+body,{mode:0o600,flag:'wx',flush:true});
    writeFileSync(marker,sign('audit-v2-initialized'),{mode:0o600,flag:'wx',flush:true});
  }
  function verifyInternal():Head{
    if(!existsSync(journal)||!existsSync(headPath)||readBounded(marker).toString('utf8')!==sign('audit-v2-initialized'))throw Error('Signed audit journal incomplete; restore a verified backup');
    const value=readBounded(headPath).toString('utf8'),at=value.indexOf('\n'),body=value.slice(at+1);
    if(at!==64||headMac(body)!==value.slice(0,at))throw Error('Audit head signature mismatch');
    const saved=JSON.parse(body) as Head;
    if(!Number.isSafeInteger(saved.seq)||saved.seq<0||!Number.isSafeInteger(saved.legacyBytes)||saved.legacyBytes<0||
       !/^[0-9a-f]{64}$/.test(saved.legacySha256))throw Error('Invalid audit checkpoint');
    const old=readBounded(legacy,true);
    if(old.length<saved.legacyBytes||sha(old.subarray(0,saved.legacyBytes))!==saved.legacySha256)
      throw Error('Audit migration prefix mismatch');
    const signed=readBounded(journal).toString('utf8');
    if(signed&&!signed.endsWith('\n'))throw Error('Incomplete audit journal record');
    let seq=0,mac=sign('audit-genesis-v2');
    for(const line of signed?signed.slice(0,-1).split('\n'):[]){
      if(!line)throw Error('Unexpected blank audit record');
      const row=JSON.parse(line) as {record:Record;mac:string};
      if(JSON.stringify(row)!==line||row.record.seq!==seq+1||row.record.previous!==mac||entryMac(row.record)!==row.mac)
        throw Error('Audit chain integrity mismatch');
      seq++;mac=row.mac;
    }
    if(seq!==saved.seq||mac!==saved.mac)throw Error('Audit journal and checkpoint disagree');
    return saved;
  }
  let head=verifyInternal(),journalBytes=statSync(journal).size,queue:Promise<unknown>=Promise.resolve(),poisoned=false;
  function enqueue<T>(fn:()=>Promise<T>){
    const work=queue.then(fn);queue=work.catch(()=>{});return work;
  }
  return {
    append(role:string,action:string,id:string,actor='legacy:'+role){
      return enqueue(async()=>{
        if(poisoned)throw Error('Audit journal unavailable');
        if(statSync(journal).size>MAX-16384||existsSync(legacy)&&statSync(legacy).size>MAX-16384)
          throw Error('Audit capacity requires operator intervention');
        if(statSync(journal).size!==journalBytes||readBounded(headPath).toString('utf8')!==headMac(JSON.stringify(head))+'\n'+JSON.stringify(head)){
          poisoned=true;throw Error('Audit storage changed while running');
        }
        const record:Record={seq:head.seq+1,previous:head.mac,at:new Date().toISOString(),role,actor,action,id};
        const mac=entryMac(record),next={...head,seq:record.seq,mac},body=JSON.stringify(next);
        const temp=headPath+'.'+randomUUID()+'.tmp';
        try{
          const line=JSON.stringify({record,mac})+'\n';
          await appendFile(journal,line,{mode:0o600,flush:true});
          journalBytes+=Buffer.byteLength(line);
          await writeFile(temp,headMac(body)+'\n'+body,{flag:'wx',mode:0o600,flush:true});
          await rename(temp,headPath);
          head=next;
          // Retain the historical plain audit format as a non-authoritative mirror.
          await appendFile(legacy,JSON.stringify({at:record.at,role,actor,action,id})+'\n',{mode:0o600,flush:true});
        }catch(e){poisoned=true;await rm(temp,{force:true}).catch(()=>{});throw e;}
      });
    },
    verify(){
      return enqueue(async()=>{
        if(poisoned)throw Error('Audit journal unavailable');
        let observed:Head;
        try{observed=verifyInternal();if(observed.seq!==head.seq||observed.mac!==head.mac)throw Error('Audit state changed while running');}
        catch(e){poisoned=true;throw e;}
        return {verified:true,entries:observed.seq,chainHead:observed.mac,legacyPrefixBytes:observed.legacyBytes};
      });
    }
  };
}

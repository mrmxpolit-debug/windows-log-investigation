import { createHash } from 'node:crypto';
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { sep } from 'node:path';

export type Role='analyst'|'reviewer'|'monitor';
export type Actor={id:string;role:Role;digest:Buffer};
export const digest=(v:string)=>createHash('sha256').update(v).digest();
const roleTypes=['analyst','reviewer','monitor'] as const;
export const validToken=(v:string)=>/^[!-~]{32,256}$/.test(v);

// Named actors are optional; existing role tokens remain compatible.
export function loadActors(env:NodeJS.ProcessEnv=process.env){
  const actors:Actor[]=[];
  for(const role of roleTypes){
    const token=env[role==='analyst'?'WLI_TOKEN':role==='reviewer'?'WLI_REVIEWER_TOKEN':'WLI_MONITOR_TOKEN'];
    if(!token)continue;
    if(!validToken(token))throw Error('Use random printable ASCII role tokens, 32 to 256 characters');
    actors.push({id:'legacy:'+role,role,digest:digest(token)});
  }
  if(env.WLI_ACTORS_FILE){
    const file=realpathSync(env.WLI_ACTORS_FILE),stat=statSync(file);
    if(!stat.isFile()||stat.size>128*1024||(file+sep).startsWith(realpathSync('.')+sep)||
      (process.platform!=='win32'&&(stat.mode&0o077)))throw Error('Use a private actor registry outside the application tree');
    let data:unknown;
    try{data=JSON.parse(readFileSync(file,'utf8'));}catch{throw Error('Invalid actor registry JSON');}
    if(!Array.isArray(data)||data.length>256||!data.length)throw Error('Actor registry must contain 1 to 256 records');
    for(const record of data){
      if(!record||typeof record!=='object'||typeof record.id!=='string'||!/^[-_.a-zA-Z0-9]{1,64}$/.test(record.id)||
         !roleTypes.some(role=>role===record.role)||typeof record.tokenSha256!=='string'||
         !/^[0-9a-f]{64}$/.test(record.tokenSha256))throw Error('Invalid actor registry record');
      actors.push({id:record.id,role:record.role,digest:Buffer.from(record.tokenSha256,'hex')});
    }
  }
  if(new Set(actors.map(x=>x.id)).size!==actors.length||new Set(actors.map(x=>x.digest.toString('hex'))).size!==actors.length)
    throw Error('Actor IDs and token digests must be unique');
  return actors;
}

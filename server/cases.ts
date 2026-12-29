import type { Express, Response } from 'express';
import { fork } from 'node:child_process';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync, realpathSync, statSync } from 'node:fs';
import { statfs, access, lstat, mkdir, open, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';
import { metrics } from './security.ts';
import { installForensics } from './forensics.ts';
import { installAuditJournal } from './auditJournal.ts';

const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
class CaseError extends Error {
  constructor(public status:number, message:string) { super(message); }
}
function fail(res:Response, err:unknown) {
  if (res.headersSent) return res.destroy();
  if (err instanceof CaseError) return res.status(err.status).json({error:err.message});
  return res.status(503).json({error:'Case storage unavailable'});
}
function analyze(dir:string,format:string,name:string,sha:string) {
  return new Promise<Record<string,unknown>>((accept,reject)=>{
    const child = fork(fileURLToPath(new URL('./analyze.ts',import.meta.url)),[],{
      execArgv:['--import','tsx','--max-old-space-size=1536'], silent:true,
      env:Object.fromEntries(Object.entries(process.env).filter(([name])=>['PATH','SYSTEMROOT','WINDIR','TEMP','TMP','TMPDIR','HOME','USERPROFILE','LANG','LC_ALL','TZ'].includes(name.toUpperCase()))),
    });
    child.stdout?.resume();
    child.stderr?.resume();
    let result: Record<string,unknown> | undefined;
    const timeout = setTimeout(()=>child.kill('SIGKILL'),180000);
    child.on('error',reject);
    child.on('message',(data:Record<string,unknown>)=>{result=data;});
    child.on('close',code=>{
      clearTimeout(timeout);
      if (code===0 && result) accept(result);
      else reject(new CaseError(422,'Cannot analyze evidence. Check format, validation and batch limits.'));
    });
    child.send({dir,format,name,sha});
  });
}

export function installCases(app:Express) {
  const root = resolve(process.env.WLI_DATA_DIR || join(homedir(),'.wli-data'));
  mkdirSync(root,{recursive:true,mode:0o700});
  const dir = realpathSync(root);
  if ((dir+sep).startsWith(realpathSync('.')+sep) || (process.platform!=='win32' && (statSync(dir).mode & 0o077)))
    throw Error('Use a private WLI_DATA_DIR outside the application directory');
  if (process.env.WLI_KEY_FILE && (resolve(process.env.WLI_KEY_FILE)+sep).startsWith(realpathSync('.')+sep))
    throw Error('Use an external key location');
  const keyPath = resolve(process.env.WLI_KEY_FILE || join(dir,'manifest.key'));
  if (!existsSync(keyPath)) {
    if (readdirSync(dir).some(id=>uuid.test(id))) throw Error('Restore the original manifest key before startup');
    writeFileSync(keyPath,randomBytes(32),{flag:'wx',mode:0o600,flush:true});
  }
  if ((realpathSync(keyPath)+sep).startsWith(realpathSync('.')+sep) ||
      (process.platform !== 'win32' && (statSync(keyPath).mode & 0o077)))
    throw Error('Use a private manifest key outside the application directory');
  const key = readFileSync(keyPath);
  if (key.length!==32) throw Error('Invalid manifest key');
  const sign = (body:string) => createHmac('sha256',key).update(body).digest('hex');
  const marker = join(dir,'key-check');
  const check = sign('wli-storage-key-v1');
  if (!existsSync(marker)) writeFileSync(marker,check,{mode:0o600,flag:'wx',flush:true});
  if (readFileSync(marker,'utf8') !== check) throw Error('Manifest key does not match this store');
  app.get('/api/storage',async (_req,res)=>{
    try {
      const space = await statfs(dir);
      await access(dir, 7);
      if (!key.equals(await readFile(keyPath))) throw Error('Key unavailable');
      const freeBytes = space.bavail * space.bsize;
      res.status(freeBytes < 768*1024*1024 ? 503 : 200).json({freeBytes,
        cases:(await readdir(dir)).filter(id=>uuid.test(id)).length});
    } catch { res.status(503).json({error:'Storage unavailable'}); }
  });
  const auditJournal=installAuditJournal(dir,sign);
  const audit=(role:string,action:string,id:string,actor?:string)=>auditJournal.append(role,action,id,actor);
  app.get('/api/audit',async(_req,res)=>{
    try{res.json(await auditJournal.verify());}
    catch{res.status(409).json({verified:false,error:'Audit integrity check failed'});}
  });
  function mismatch():never {
    metrics.integrityFailures++;
    throw new CaseError(409,'Case integrity check failed');
  }
  async function manifest(id:string) {
    if (!uuid.test(id)) throw new CaseError(404,'Unknown case');
    let text;
    try {
      const folder=await lstat(join(dir,id));
      if(!folder.isDirectory())return mismatch();
      const f=await lstat(join(dir,id,'manifest'));
      if(!f.isFile()||f.size>64*1024)return mismatch();
      text=await readFile(join(dir,id,'manifest'),'utf8');
    }catch(e) { if(e instanceof CaseError)throw e; throw new CaseError(404,'Unknown case'); }
    const [mac,body] = text.split('\n');
    if (!body || sign(body)!==mac || text!==mac+'\n'+body) mismatch();
    const record = JSON.parse(body);
    if (record.id!==id) mismatch();
    return record;
  }
  app.get('/api/cases',async (req,res)=>{
    try {
      const ids = (await readdir(dir)).filter(id=>uuid.test(id)).sort();
      const after = typeof req.query.after==='string' ? req.query.after : '';
      const page = ids.filter(id=>id>after).slice(0,101);
      const cases = [];
      for (const id of page.slice(0,100)) {
        try { cases.push(await manifest(id)); }
        catch { cases.push({id,error:'Manifest unavailable or invalid'}); }
      }
      res.json({cases,next:page.length>100?page[99]:null});
    } catch (e) { fail(res,e); }
  });
  app.post('/api/cases',async (req,res)=>{
    const format = req.is('application/x-ndjson') ? 'jsonl' : req.is('application/xml') ? 'xml' : '';
    if (!format) return res.status(415).json({error:'Send raw JSONL or XML'});
    const limit = (format==='xml'?10:128)*1024*1024;
    const expected = req.get('X-Evidence-SHA256')?.toLowerCase();
    if (expected!==undefined && !/^[0-9a-f]{64}$/.test(expected))
      return res.status(400).json({error:'Invalid expected SHA-256'});
    if (Number(req.get('content-length'))>limit) return res.status(413).json({error:'Evidence too large'});
    if (metrics.active) return res.status(503).set('Retry-After','5').json({error:'Analysis busy'});
    metrics.active++;
    const id = randomUUID(), stage = join(dir,'.pending-'+id);
    const name = typeof req.query.name === 'string' ? req.query.name.slice(0,200) : 'evidence.'+format;
    try {
      if (!key.equals(await readFile(keyPath))) throw Error('Key unavailable');
      const space = await statfs(dir);
      if (space.bavail * space.bsize < 768*1024*1024)
        throw new CaseError(507,'Insufficient storage reserve');
      await mkdir(stage,{mode:0o700});
      const hash = createHash('sha256');
      let bytes = 0;
      const handle = await open(join(stage,'input'),'wx',0o600);
      try {
        for await (const chunk of req.iterator({destroyOnReturn:false})) {
          bytes += chunk.length;
          if (bytes>limit) throw new CaseError(413,'Evidence too large');
          hash.update(chunk);
          await handle.writeFile(chunk);
        }
        await handle.sync();
      } finally { await handle.close(); }
      const sha = hash.digest('hex');
      if (expected && expected!==sha) mismatch();
      const analysis = await analyze(stage,format,name,sha);
      const record = {id,name,format,bytes,sha256:sha,expectedMatched:Boolean(expected),
        created:new Date().toISOString(),...analysis};
      const body = JSON.stringify(record);
      await writeFile(join(stage,'manifest'),sign(body)+'\n'+body,{mode:0o600,flag:'wx',flush:true});
      await audit(res.locals.role,'publish',id,res.locals.actor);
      await rename(stage,join(dir,id));
      metrics.stored++;
      res.status(201).json(record);
    } catch (err) {
      await rm(stage,{recursive:true,force:true}).catch(()=>{});
      await audit(res.locals.role,'rejected',id,res.locals.actor).catch(()=>{});
      fail(res,err);
    } finally { metrics.active--; }
  });
  installForensics(app,{dir,manifest,sign,audit,mismatch,fail});
  app.get('/api/cases/:id/:part',async (req,res)=>{
    const {id,part} = req.params;
    let download: Awaited<ReturnType<typeof open>> | undefined;
    try {
      if (!['input','results','verify'].includes(part)) throw new CaseError(404,'Unknown case item');
      const record = await manifest(id);
      for (const item of ['input','results']) {
        const info=await lstat(join(dir,id,item)).catch(()=>mismatch());
        if(!info.isFile())mismatch();
        const handle = await open(join(dir,id,item),'r').catch(()=>mismatch());
        try {
          const hash = createHash('sha256');
          for await (const chunk of handle.createReadStream({autoClose:false,start:0})) hash.update(chunk);
          if (hash.digest('hex')!==(item==='input'?record.sha256:record.results_sha256)) mismatch();
          if (item===part) download=handle;
        } finally { if (handle!==download) await handle.close(); }
      }
      await audit(res.locals.role,part,id,res.locals.actor);
      if (part==='verify') return res.json({verified:true,...record});
      res.attachment(id+'.'+(part==='input'?record.format:'results.jsonl'));
      await pipeline(download!.createReadStream({start:0,autoClose:false}),res);
    } catch (err) {
      await audit(res.locals.role,'read_failed',uuid.test(id)?id:'unknown',res.locals.actor).catch(()=>{});
      fail(res,err);
    } finally { await download?.close(); }
  });
}

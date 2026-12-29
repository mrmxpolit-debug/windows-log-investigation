import { timingSafeEqual } from 'node:crypto';
import { digest, loadActors } from './actors.ts';
import type { Express } from 'express';

export const production = process.env.NODE_ENV === 'production' || process.argv.includes('--production');
export const host = process.env.HOST ?? '127.0.0.1';
export const secured = Boolean(process.env.WLI_TOKEN || process.env.WLI_ACTORS_FILE);
export const metrics = {requests:0,failed:0,denied:0,throttled:0,active:0,stored:0,integrityFailures:0};

export function secure(app: Express) {
  if(!['127.0.0.1','::1','localhost'].includes(host)&&(!production||process.env.WLI_ALLOW_REMOTE_HTTP!=='1'))
    throw Error('Non-loopback HTTP requires explicitly configured protected network deployment');
  const actors=loadActors();
  if((production||secured)&&!actors.some(actor=>actor.role==='analyst'))
    throw Error('Set WLI_TOKEN or configure a named analyst in WLI_ACTORS_FILE');
  if(!secured&&actors.length)throw Error('An analyst token is required if other roles are enabled');
  app.disable('x-powered-by');
  app.use((_req,res,next)=>{
    res.set({'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',
      'Permissions-Policy':'camera=(), microphone=(), geolocation=()'});
    if (production) res.set('Content-Security-Policy',
      "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'self' 'unsafe-inline'");
    next();
  });
  const attempts = new Map<string,{until:number; count:number}>();
  app.use('/api',(req,res,next)=>{
    metrics.requests++;
    res.set('Cache-Control','no-store');
    res.once('finish',()=>{ if (res.statusCode>=400) metrics.failed++; });
    if (req.path === '/live' && req.method === 'GET') return res.json({status:'up'});
    const ip = req.socket.remoteAddress ?? 'local';
    const now = Date.now();
    if (attempts.size >= 4096) for (const [id,v] of attempts) if (v.until <= now) attempts.delete(id);
    let budget = attempts.get(ip);
    if (!budget || budget.until <= now) budget = {until:now+60000,count:0};
    const token=req.get('authorization')?.match(/^Bearer ([!-~]{32,256})$/)?.[1];
    const supplied=digest(token??'');
    let actor: (typeof actors)[number] | {id:string;role:'analyst'} | undefined;
    if(!secured)actor={id:'local-development',role:'analyst'};
    else for(const candidate of actors)if(timingSafeEqual(candidate.digest,supplied)&&token)actor=candidate;
    const role=actor?.role;
    if (!role) {
      metrics.denied++;
      if (++budget.count > 20 || attempts.size >= 4096) {
        metrics.throttled++;
        return res.status(429).set('Retry-After','60').json({error:'Retry later'});
      }
      attempts.set(ip,budget);
      return res.status(401).set('WWW-Authenticate','Bearer').json({error:'Authentication required'});
    }
    res.locals.role = role;
    res.locals.actor = actor!.id;
    if (req.path === '/session') return res.json({role,secured,actorId:actor!.id});
    if (role === 'monitor' && !['/health','/metrics','/storage','/audit'].includes(req.path) ||
        role === 'reviewer' && req.method !== 'GET')
      return res.status(403).json({error:'Permission denied'});
    next();
  });
  app.get('/api/metrics',(_req,res)=>res.json({...metrics,uptimeSeconds:Math.floor(process.uptime()),
    rssBytes:process.memoryUsage().rss}));
}

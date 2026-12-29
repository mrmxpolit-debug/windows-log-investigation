import { createHash, timingSafeEqual } from 'node:crypto';
import type { Express } from 'express';

export const production = process.env.NODE_ENV === 'production' || process.argv.includes('--production');
export const host = process.env.HOST ?? '127.0.0.1';
const digest = (v:string) => createHash('sha256').update(v).digest();
export const secured = Boolean(process.env.WLI_TOKEN);
export const metrics = {requests:0,failed:0,denied:0,throttled:0,active:0,stored:0,integrityFailures:0};

export function secure(app: Express) {
  if (!production && !['127.0.0.1','::1','localhost'].includes(host))
    throw Error('Development is loopback only');
  if ((production || secured) && !/^\S{32,256}$/.test(process.env.WLI_TOKEN ?? ''))
    throw Error('Set WLI_TOKEN to a random token of 32 to 256 characters');
  const roles = new Map<string,Buffer>();
  for (const [role,token] of Object.entries({analyst:process.env.WLI_TOKEN,
    reviewer:process.env.WLI_REVIEWER_TOKEN,monitor:process.env.WLI_MONITOR_TOKEN})) {
    if (!token) continue;
    if (!secured || !/^[!-~]{32,256}$/.test(token) || [...roles.values()].some(x=>x.equals(digest(token))))
      throw Error('Use distinct random ASCII tokens with at least 32 characters');
    roles.set(role,digest(token));
  }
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
    const supplied = digest(req.get('authorization')?.match(/^Bearer ([!-~]{32,256})$/)?.[1] ?? '');
    const role = secured ? [...roles].find(([,v])=>timingSafeEqual(v,supplied))?.[0] : 'analyst';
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
    if (req.path === '/session') return res.json({role,secured});
    if (role === 'monitor' && !['/health','/metrics','/storage'].includes(req.path) ||
        role === 'reviewer' && req.method !== 'GET')
      return res.status(403).json({error:'Permission denied'});
    next();
  });
  app.get('/api/metrics',(_req,res)=>res.json({...metrics,uptimeSeconds:Math.floor(process.uptime()),
    rssBytes:process.memoryUsage().rss}));
}

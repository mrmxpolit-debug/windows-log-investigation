import { production, host, secure, secured } from './server/security.ts';
import { installCases } from './server/cases.ts';
import { findingIndex, recordKey, reconstruct } from './server/reconstruction.ts';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import {
  computeSha256,
  loadNormalizedSchema,
  normalizeEventXml,
  serializeDeterministic,
  validateNormalizedEvent,
} from './server/normalizer.ts';
import {
  exportFindingsToCsv,
  exportFindingsToJsonl,
  loadDetectionRules,
  runDetectionEngine,
} from './server/detectionEngine.ts';
import {
  exportCorrelationsToCsv,
  exportCorrelationsToJsonl,
  loadCorrelationRules,
  runCorrelationPipeline,
} from './server/correlationEngine.ts';
import { loadInvestigationFixtures } from './server/fixtures.ts';
import type { CorrelationResult, DetectionFinding, NormalizedEvent } from './server/types.ts';

const PORT = Number(process.env.PORT ?? 3000);
const HOST = host;

function buildInvestigationResponse(params: {
  sourceFile: string;
  sourceSha256: string;
  events: NormalizedEvent[];
  malformedLines?: number;
  lineErrors?: string[];
}) {
  const { sourceFile, sourceSha256, events: input, malformedLines = 0, lineErrors = [] } = params;

  const detectionRules = loadDetectionRules();
  const correlationRules = loadCorrelationRules();

  const validationResults = input.map((ev, idx) => {
    const res = validateNormalizedEvent(ev);
    return {
      index: idx,
      record_id: ev?.record_id ?? null,
      event_id: ev?.event_id ?? null,
      valid: res.valid,
      errors: res.errors,
    };
  });

  // Keep per-input diagnostics, but only publish and analyze validated events.
  const events = input.filter((_, i) => validationResults[i].valid);
  const validCount = events.length;
  const detectionRun = runDetectionEngine(events, detectionRules);
  const correlations = runCorrelationPipeline(detectionRun.findings, correlationRules);

  const index = findingIndex(detectionRun.findings);
  const reconstruction = reconstruct(events, index);
  const timeline = [...events]
    .sort((a, b) => {
      const ta = a.timestamp_utc ? new Date(a.timestamp_utc).getTime() : 0;
      const tb = b.timestamp_utc ? new Date(b.timestamp_utc).getTime() : 0;
      return ta - tb;
    })
    .map((ev) => {
      const matchedFindings = index.get(recordKey(ev)) ?? [];
      return {
        event: ev,
        findingsCount: matchedFindings.length,
        highestSeverity:
          ['critical', 'high', 'medium', 'low', 'informational'].find(
            severity => matchedFindings.some(f => f.severity === severity),
          ) ?? null,
        matchedRuleIds: matchedFindings.map((f) => f.rule_id),
      };
    });

  return {
    provenance: {
      source_file: sourceFile,
      source_sha256: sourceSha256,
      processed_at: new Date().toISOString(),
    },
    summary: {
      events_read: input.length + malformedLines,
      events_valid: validCount,
      events_malformed: malformedLines + (input.length - validCount),
      rules_loaded: detectionRules.length,
      correlation_rules_loaded: correlationRules.length,
      total_findings: detectionRun.findings.length,
      total_correlations: correlations.length,
      severity_summary: detectionRun.severitySummary,
      elapsed_seconds: detectionRun.elapsedSeconds,
    },
    validation: validationResults,
    lineErrors,
    events,
    ruleStats: detectionRun.results.map((r) => ({
      rule_id: r.rule_id,
      rule_title: r.rule_title,
      events_evaluated: r.events_evaluated,
      findings: r.findings.length,
      errors: r.errors.length,
      execution_time_seconds: Number(r.execution_time_seconds.toFixed(6)),
    })),
    findings: detectionRun.findings,
    correlations,
    timeline,
    reconstruction,
  };
}

async function startServer() {
  const app = express();
  secure(app);
  if (secured) installCases(app);
  app.use(express.json({ limit: '10mb' }));

  app.get('/api/health', (_req, res) => {
    const detectionRules = loadDetectionRules();
    const correlationRules = loadCorrelationRules();
    const enabled=new Set(detectionRules.filter(r=>r.is_active).map(r=>r.id));
    const chains=new Set(correlationRules.filter(r=>r.is_active).map(r=>r.id));
    const unique=new Set(detectionRules.map(r=>r.id)).size===detectionRules.length&&new Set(correlationRules.map(r=>r.id)).size===correlationRules.length;
    const ready=unique&&Array.from({length:14},(_,i)=>'win-sec-'+String(i+1).padStart(4,'0')).every(id=>enabled.has(id))
      &&Array.from({length:3},(_,i)=>'win-cor-'+String(i+1).padStart(4,'0')).every(id=>chains.has(id));
    res.status(ready ? 200 : 503).json({
      status: ready ? 'ok' : 'degraded',
      platform: 'Windows Log Investigation & Digital Forensics Platform',
      runtime: 'Node.js',
      detection_rules: detectionRules.length,
      correlation_rules: correlationRules.length,
    });
  });

  app.get('/api/rules', (_req, res) => {
    const detectionRules = loadDetectionRules();
    const correlationRules = loadCorrelationRules();
    const schema = loadNormalizedSchema();
    res.json({
      detectionRules,
      correlationRules,
      schema,
    });
  });

  app.get('/api/fixtures', (_req, res) => {
    const fixtures = loadInvestigationFixtures();
    res.json({ fixtures });
  });

  app.post('/api/investigate/xml', (req, res) => {
    try {
      const { xml, sourceFile = 'evidence.xml' } = req.body as {
        xml?: string;
        sourceFile?: string;
      };
      if (!xml || typeof xml !== 'string' || !xml.trim()) {
        return res.status(400).json({ error: 'xml field is required and must be non-empty' });
      }
      const cleanSourceFile = String(sourceFile).trim() || 'evidence.xml';
      const sourceSha256 = computeSha256(xml);
      const events = normalizeEventXml(xml, cleanSourceFile, sourceSha256);
      if(events.length>50000)return res.status(413).json({error:'Temporary investigation record limit exceeded; use saved intake'});
      const payload = buildInvestigationResponse({
        sourceFile: cleanSourceFile,
        sourceSha256,
        events,
      });
      return res.json(payload);
    } catch (err) {
      return res.status(400).json({ error: "Invalid input" });
    }
  });

  app.post('/api/investigate/jsonl', (req, res) => {
    try {
      const { jsonl, sourceFile = 'normalized.jsonl' } = req.body as {
        jsonl?: string;
        sourceFile?: string;
      };
      if (!jsonl || typeof jsonl !== 'string' || !jsonl.trim()) {
        return res.status(400).json({ error: 'jsonl field is required and must be non-empty' });
      }
      const cleanSourceFile = String(sourceFile).trim() || 'normalized.jsonl';
      const sourceSha256 = computeSha256(jsonl);

      const events: NormalizedEvent[] = [];
      const lineErrors: string[] = [];
      let malformedLines = 0;

      const lines = jsonl.split(/\r?\n/);
      if(lines.length>50001)return res.status(413).json({error:'Temporary investigation record limit exceeded; use saved intake'});
      lines.forEach((rawLine, idx) => {
        const line = rawLine.trim();
        if (!line) return;
        try {
          const parsed = JSON.parse(line) as NormalizedEvent;
          events.push(parsed);
        } catch (err) {
          malformedLines += 1;
          lineErrors.push(`Line ${idx + 1}: invalid JSON`);
        }
      });

      if (events.length === 0 && malformedLines > 0) {
        return res.status(400).json({ error: lineErrors.join('; ') });
      }

      if(events.length>50000)return res.status(413).json({error:'Temporary investigation record limit exceeded; use saved intake'});
      const payload = buildInvestigationResponse({
        sourceFile: cleanSourceFile,
        sourceSha256,
        events,
        malformedLines,
        lineErrors,
      });
      return res.json(payload);
    } catch (err) {
      return res.status(400).json({ error: "Invalid input" });
    }
  });

  app.post('/api/export', (req, res) => {
    try {
      const { target, format, data } = req.body as {
        target: 'events' | 'findings' | 'correlations' | 'reconstruction';
        format: 'jsonl' | 'csv';
        data: unknown[];
      };

      if(Array.isArray(data)&&data.length>50000)return res.status(413).json({error:'Export record limit exceeded'});
      if (!Array.isArray(data)) {
        return res.status(400).json({ error: 'data must be an array' });
      }

      if (target === 'events' || target === 'reconstruction') {
        const content =
          data.map((ev) => serializeDeterministic(ev)).join('\n') + (data.length ? '\n' : '');
        res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
        return res.send(content);
      }

      if (target === 'findings') {
        const findings = data as DetectionFinding[];
        if (format === 'csv') {
          res.setHeader('Content-Type', 'text/csv; charset=utf-8');
          return res.send(exportFindingsToCsv(findings));
        }
        res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
        return res.send(exportFindingsToJsonl(findings));
      }

      if (target === 'correlations') {
        const correlations = data as CorrelationResult[];
        if (format === 'csv') {
          res.setHeader('Content-Type', 'text/csv; charset=utf-8');
          return res.send(exportCorrelationsToCsv(correlations));
        }
        res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
        return res.send(exportCorrelationsToJsonl(correlations));
      }

      return res.status(400).json({ error: 'Unsupported export target' });
    } catch (err) {
      return res.status(500).json({ error: "Invalid input" });
    }
  });


  app.use('/api', (_req,res)=>res.status(404).json({error:'Unknown endpoint'}));
  const onError: express.ErrorRequestHandler = (err,_req,res,_next)=>{
    const status = err.status === 413 ? 413 : 400;
    res.status(status).json({error:status===413?'Request too large':'Invalid request'});
  };
  app.use(onError);
  if (!production) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (!fs.existsSync(path.join(distDir, 'index.html'))) {
      throw new Error('Dashboard build missing. Run npm run build before production startup.');
    }
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const listener = app.listen(PORT, HOST, () => {
    const address = listener.address();
    const port = typeof address === 'object' && address ? address.port : PORT;
    console.log(`WLI & DFP server listening on http://${HOST}:${port}`);
  });
  listener.requestTimeout = 180000;
  listener.headersTimeout = 15000;
  for (const signal of ['SIGINT','SIGTERM']) process.once(signal, () => {
    listener.close();
    setTimeout(()=>listener.closeAllConnections(), 200000).unref();
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});

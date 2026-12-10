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

const PORT = 3000;
const HOST = '0.0.0.0';

function buildInvestigationResponse(params: {
  sourceFile: string;
  sourceSha256: string;
  events: NormalizedEvent[];
  malformedLines?: number;
  lineErrors?: string[];
}) {
  const { sourceFile, sourceSha256, events, malformedLines = 0, lineErrors = [] } = params;

  const detectionRules = loadDetectionRules();
  const correlationRules = loadCorrelationRules();

  const validationResults = events.map((ev, idx) => {
    const res = validateNormalizedEvent(ev);
    return {
      index: idx,
      record_id: ev.record_id,
      event_id: ev.event_id,
      valid: res.valid,
      errors: res.errors,
    };
  });

  const validCount = validationResults.filter((v) => v.valid).length;
  const detectionRun = runDetectionEngine(events, detectionRules);
  const correlations = runCorrelationPipeline(detectionRun.findings, correlationRules);

  const timeline = [...events]
    .sort((a, b) => {
      const ta = a.timestamp_utc ? new Date(a.timestamp_utc).getTime() : 0;
      const tb = b.timestamp_utc ? new Date(b.timestamp_utc).getTime() : 0;
      return ta - tb;
    })
    .map((ev) => {
      const matchedFindings = detectionRun.findings.filter((f) =>
        f.event_references.some(
          (er) => er.record_id === ev.record_id && er.source_sha256 === ev.source_sha256,
        ),
      );
      return {
        event: ev,
        findingsCount: matchedFindings.length,
        highestSeverity:
          matchedFindings.length > 0 ? matchedFindings[0].severity : null,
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
      events_read: events.length + malformedLines,
      events_valid: validCount,
      events_malformed: malformedLines + (events.length - validCount),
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
  };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '10mb' }));

  app.get('/api/health', (_req, res) => {
    const detectionRules = loadDetectionRules();
    const correlationRules = loadCorrelationRules();
    res.json({
      status: 'ok',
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
      const payload = buildInvestigationResponse({
        sourceFile: cleanSourceFile,
        sourceSha256,
        events,
      });
      return res.json(payload);
    } catch (err) {
      return res.status(400).json({ error: (err as Error).message });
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
      lines.forEach((rawLine, idx) => {
        const line = rawLine.trim();
        if (!line) return;
        try {
          const parsed = JSON.parse(line) as NormalizedEvent;
          events.push(parsed);
        } catch (err) {
          malformedLines += 1;
          lineErrors.push(`Line ${idx + 1}: ${(err as Error).message}`);
        }
      });

      if (events.length === 0 && malformedLines > 0) {
        return res.status(400).json({ error: lineErrors.join('; ') });
      }

      const payload = buildInvestigationResponse({
        sourceFile: cleanSourceFile,
        sourceSha256,
        events,
        malformedLines,
        lineErrors,
      });
      return res.json(payload);
    } catch (err) {
      return res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/export', (req, res) => {
    try {
      const { target, format, data } = req.body as {
        target: 'events' | 'findings' | 'correlations';
        format: 'jsonl' | 'csv';
        data: unknown[];
      };

      if (!Array.isArray(data)) {
        return res.status(400).json({ error: 'data must be an array' });
      }

      if (target === 'events') {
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
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, HOST, () => {
    console.log(`WLI & DFP server listening on http://${HOST}:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});

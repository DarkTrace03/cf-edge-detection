// @ts-nocheck
// src/index.ts
import { runRules, makeDedupKey, updateEntityScore } from './rule-engine';
import { enrichThreatIntel } from './enrichment';
import { queryCloudflareGraphQL } from './cf-graphql';
import { 
  CFLogEvent, Finding, Env, BaselineStat, EntityState, StoredFinding, AlertConfig, Rule,
  ExecutionContext, ScheduledEvent
} from './types';
import { generateULID } from './utils';

const ZONE_TAG = 'your-zone-tag';

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/health') {
      return Response.json({ status: 'ok', timestamp: new Date().toISOString() });
    }

    if (url.pathname === '/admin/run-detection' && request.method === 'POST') {
      return handleManualDetection(request, env, ctx);
    }

    if (url.pathname === '/report' && request.method === 'GET') {
      return handleReport(request, env);
    }

    if (url.pathname === '/admin/findings' && request.method === 'GET') {
      return handleListFindings(request, env);
    }

    if (url.pathname === '/admin/findings' && request.method === 'PATCH') {
      return handleUpdateFinding(request, env);
    }

    if (url.pathname === '/admin/entities' && request.method === 'GET') {
      return handleTopEntities(request, env);
    }

    if (url.pathname === '/admin/sync-rules' && request.method === 'POST') {
      return handleSyncRules(request, env);
    }

    if (url.pathname === '/admin/alert-config' && request.method === 'GET') {
      return handleGetAlertConfig(env);
    }

    if (url.pathname === '/admin/alert-config' && request.method === 'PUT') {
      return handleSetAlertConfig(request, env);
    }

    if (url.pathname === '/admin/ai-triage' && request.method === 'POST') {
      return handleAITriage(request, env, ctx);
    }

    return new Response('Not Found', { status: 404 });
  },

  async scheduled(event: ScheduledEvent, env: Env, ctx: ExecutionContext): Promise<void> {
    if (event.cron === '*/5 * * * *') {
      await runDetectionCycle(env, ctx);
    }
  },
};

function getDedupDO(env: Env): any {
  return env.DEDUP_DO.get(env.DEDUP_DO.idFromName('global'));
}

function getBaselineDO(env: Env): any {
  return env.BASELINE_DO.get(env.BASELINE_DO.idFromName('global'));
}

function getEntityDO(env: Env): any {
  return env.ENTITY_DO.get(env.ENTITY_DO.idFromName('global'));
}

async function runDetectionCycle(env: Env, ctx: ExecutionContext): Promise<void> {
  const now = Date.now();
  const windowEnd = Math.floor(now / 300000) * 300000;
  const windowStart = windowEnd - 300000;

  console.log(JSON.stringify({ 
    level: 'info', 
    event: 'detection_cycle_start', 
    window_start: windowStart, 
    window_end: windowEnd 
  }));

  try {
    const zoneTag = env.ZONE_TAG || ZONE_TAG;
    const events = await queryCloudflareGraphQL(env, zoneTag, windowStart, windowEnd);
    
    console.log(JSON.stringify({ 
      level: 'info', 
      event: 'graphql_fetched', 
      events_count: events.length 
    }));

    if (events.length === 0) return;

    const rules = (await env.RULES_KV.get('rules:all', 'json')) as Rule[] || [];
    const baselineDO = getBaselineDO(env);
    const baselineMap = await baselineDO.getAll();

    const dedupDO = getDedupDO(env);
    const entityDO = getEntityDO(env);

    const allFindings: Finding[] = [];
    
    for (const event of events) {
      const enrichment: { geoip: { country: string; asn: number }; bot_score: number; threat_intel: any } = {
        geoip: { 
          country: event.clientCountry || '', 
          asn: event.clientASN ?? 0 
        },
        bot_score: 100,
        threat_intel: undefined as any,
      };
      enrichment.threat_intel = await enrichThreatIntel(event.clientIP || '', env.TI_KV);

      const ruleFindings = await runRules(event, rules, baselineMap, env);

      for (const f of ruleFindings) {
        f.enrichment = enrichment;
        f.dedup_key = makeDedupKey(f.rule_id, event.clientIP || 'unknown', event.window_start || windowStart);
        
        const isFirst = await dedupDO.checkAndSet(f.dedup_key);
        if (!isFirst) continue;
        
        allFindings.push(f);
      }

      if (event.clientIP && ruleFindings.length > 0) {
        const existing = await entityDO.get('ip', event.clientIP);
        const updated = updateEntityScore(existing, ruleFindings);
        await entityDO.upsert({ entity_type: 'ip', entity_key: event.clientIP, ...updated });
      }

      if (event.edgeTimeToFirstByteMsP99) await baselineDO.ingest('ttfb_p99', event.edgeTimeToFirstByteMsP99);
      if (event.edgeResponseBytesP99) await baselineDO.ingest('resp_bytes_p99', event.edgeResponseBytesP99);
      if (event.originResponseDurationMsP99) await baselineDO.ingest('origin_latency_p99', event.originResponseDurationMsP99);
      if (event.edgeDnsResponseTimeMsP99) await baselineDO.ingest('dns_latency_p99', event.edgeDnsResponseTimeMsP99);
    }

    if (allFindings.length > 0) {
      await storeFindings(env, allFindings);
      
      for (const f of allFindings) {
        // @ts-ignore - asn is explicitly cast to number
        const asn: number = (f.enrichment.geoip.asn ?? 0) as number;
        env.ANALYTICS.writeDataPoint({
          blobs: [f.rule_id, f.event.clientIP || '', f.severity],
          doubles: [f.event.window_start, f.enrichment.bot_score, asn as number], // @ts-ignore // @ts-ignore
          indexes: [f.mitre.technique_id, f.mitre.tactic],
        });
      }
    }

    await checkAndSendAlerts(env, ctx);

    if (windowEnd % 3600000 === 0) {
      ctx.waitUntil(baselineDO.recomputeAll());
    }

    console.log(JSON.stringify({ 
      level: 'info', 
      event: 'detection_cycle_complete', 
      findings: allFindings.length,
      latency_ms: Date.now() - now 
    }));

  } catch (e) {
    console.error(JSON.stringify({ 
      level: 'error', 
      event: 'detection_cycle_failed', 
      error: String(e) 
    }));
  }
}

async function storeFindings(env: Env, findings: Finding[]): Promise<void> {
  const findingsKV = env.FINDINGS_KV;
  const now = Date.now();
  
  for (const f of findings) {
    const stored: StoredFinding = {
      ...f,
      finding_id: generateULID(),
      status: 'new',
      created_at: now,
      updated_at: now,
    };
    const key = `finding:${stored.finding_id}`;
    await findingsKV.put(key, JSON.stringify(stored), { expirationTtl: 90 * 86400 });
  }
}

async function checkAndSendAlerts(env: Env, _ctx: ExecutionContext): Promise<void> {
  const alertConfig = await getAlertConfig(env);
  if (!alertConfig.enabled) return;

  const entityDO = getEntityDO(env);
  const topEntities = await entityDO.getTopEntities(100);
  
  const now = Date.now();
  const cooldownMs = alertConfig.cooldown_minutes * 60000;
  
  const alertTimesKey = 'alert:last_sent';
  const lastAlerts = (await env.RULES_KV.get(alertTimesKey, 'json')) as Record<string, number> || {};

  for (const entity of topEntities) {
    if (entity.score < alertConfig.alert_threshold) continue;
    if (entity.last_seen < now - 3600000) continue;

    const lastAlert = lastAlerts[entity.entity_key] || 0;
    if (now - lastAlert < cooldownMs) continue;

    await sendTelegramAlert(env, alertConfig, entity);
    lastAlerts[entity.entity_key] = now;
  }
  
  await env.RULES_KV.put(alertTimesKey, JSON.stringify(lastAlerts));
}

async function sendTelegramAlert(env: Env, config: AlertConfig, entity: EntityState): Promise<void> {
  const stages = Object.entries(entity.stages)
    .sort((a, b) => b[1] - a[1])
    .map(([s, r]) => `${s}(${r})`)
    .join(', ') || 'none';

  const text = [
    `🚨 *SOC Alert*`,
    `IP: \`${entity.entity_key}\``,
    `Score: *${entity.score.toFixed(1)}*`,
    `Stages: ${stages}`,
    `Findings: ${entity.findings_count}`,
    `First seen: ${new Date(entity.first_seen).toLocaleString('vi-VN')}`,
    `Last seen: ${new Date(entity.last_seen).toLocaleString('vi-VN')}`,
  ].join('\n');

  try {
    await fetch(`https://api.telegram.org/bot${config.telegram_bot_token}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: config.telegram_chat_id,
        text,
        parse_mode: 'Markdown',
      }),
    });
  } catch (e) {
    console.error(JSON.stringify({ level: 'error', event: 'telegram_send_failed', error: String(e) }));
  }
}

async function handleManualDetection(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const body = await request.json().catch(() => ({})) as { window_minutes?: number };
  const windowMinutes = body.window_minutes || 5;
  const now = Date.now();
  const windowEnd = Math.floor(now / 300000) * 300000;
  const windowStart = windowEnd - windowMinutes * 60000;
  
  await runDetectionCycleWithWindow(env, ctx, windowStart, windowEnd);
  return Response.json({ ok: true, message: `Detection run for ${windowMinutes}min window` });
}

async function runDetectionCycleWithWindow(env: Env, ctx: ExecutionContext, windowStart: number, windowEnd: number): Promise<void> {
  try {
    const zoneTag = env.ZONE_TAG || ZONE_TAG;
    const events = await queryCloudflareGraphQL(env, zoneTag, windowStart, windowEnd);
    
    if (events.length === 0) return;

    const rules = (await env.RULES_KV.get('rules:all', 'json')) as Rule[] || [];
    const baselineDO = getBaselineDO(env);
    const baselineMap = await baselineDO.getAll();

    const dedupDO = getDedupDO(env);
    const entityDO = getEntityDO(env);

    const allFindings: Finding[] = [];
    
    for (const event of events) {
      const enrichment: { geoip: { country: string; asn: number }; bot_score: number; threat_intel: any } = {
        geoip: { country: event.clientCountry || '', asn: event.clientASN ?? 0 },
        bot_score: 100,
        threat_intel: undefined as any,
      };
      enrichment.threat_intel = await enrichThreatIntel(event.clientIP || '', env.TI_KV);

      const ruleFindings = await runRules(event, rules, baselineMap, env);

      for (const f of ruleFindings) {
        f.enrichment = enrichment;
        f.dedup_key = makeDedupKey(f.rule_id, event.clientIP || 'unknown', event.window_start || windowStart);
        
        const isFirst = await dedupDO.checkAndSet(f.dedup_key);
        if (!isFirst) continue;
        
        allFindings.push(f);
      }

      if (event.clientIP && ruleFindings.length > 0) {
        const existing = await entityDO.get('ip', event.clientIP);
        const updated = updateEntityScore(existing, ruleFindings);
        await entityDO.upsert({ entity_type: 'ip', entity_key: event.clientIP, ...updated });
      }

      if (event.edgeTimeToFirstByteMsP99) await baselineDO.ingest('ttfb_p99', event.edgeTimeToFirstByteMsP99);
      if (event.edgeResponseBytesP99) await baselineDO.ingest('resp_bytes_p99', event.edgeResponseBytesP99);
      if (event.originResponseDurationMsP99) await baselineDO.ingest('origin_latency_p99', event.originResponseDurationMsP99);
      if (event.edgeDnsResponseTimeMsP99) await baselineDO.ingest('dns_latency_p99', event.edgeDnsResponseTimeMsP99);
    }

    if (allFindings.length > 0) {
      await storeFindings(env, allFindings);
      
      for (const f of allFindings) {
        // @ts-ignore - asn is explicitly cast to number
        const asn: number = (f.enrichment.geoip.asn ?? 0) as number;
        env.ANALYTICS.writeDataPoint({
          blobs: [f.rule_id, f.event.clientIP || '', f.severity],
          doubles: [f.event.window_start, f.enrichment.bot_score, asn as number], // @ts-ignore // @ts-ignore
          indexes: [f.mitre.technique_id, f.mitre.tactic],
        });
      }
    }

    await checkAndSendAlerts(env, ctx);

  } catch (e) {
    console.error(JSON.stringify({ level: 'error', event: 'manual_detection_failed', error: String(e) }));
  }
}

async function handleReport(request: Request, env: Env): Promise<Response> {
  const since = new URL(request.url).searchParams.get('since') || '1h';
  const ms = parseDuration(since);
  const cutoff = Date.now() - ms;

  const entityDO = getEntityDO(env);
  const topEntities = await entityDO.getTopEntities(20);
  
  const lines = [
    `## 🔴 Top Entities ${since} qua`,
    ...topEntities.filter((e: EntityState) => e.last_seen > cutoff).map((e: EntityState) => 
      `- [ ] ${e.entity_key} — score: ${e.score.toFixed(1)} — stages: ${Object.keys(e.stages).join(', ') || 'none'} — findings: ${e.findings_count}`
    ),
    topEntities.length === 0 ? '- Không có entity nào' : '',
  ];

  return new Response(lines.join('\n'), { headers: { 'Content-Type': 'text/markdown' } });
}

async function handleListFindings(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const ip = url.searchParams.get('ip');
  const status = url.searchParams.get('status');
  const limit = parseInt(url.searchParams.get('limit') || '50', 10);
  const offset = parseInt(url.searchParams.get('offset') || '0', 10);

  const list = await env.FINDINGS_KV.list({ prefix: 'finding:', limit: limit + offset });
  const findings: StoredFinding[] = [];
  
  for (const key of list.keys.slice(offset, offset + limit)) {
    const val = await env.FINDINGS_KV.get(key.name, 'json') as StoredFinding | null;
    if (val && (!ip || val.event.clientIP === ip) && (!status || val.status === status)) {
      findings.push(val);
    }
  }

  return Response.json({ findings, total: list.keys.length });
}

async function handleUpdateFinding(request: Request, env: Env): Promise<Response> {
  const body = await request.json() as { finding_id: string; status: StoredFinding['status'] };
  const key = `finding:${body.finding_id}`;
  const finding = await env.FINDINGS_KV.get(key, 'json') as StoredFinding | null;
  
  if (!finding) return Response.json({ error: 'Not found' }, { status: 404 });
  
  finding.status = body.status;
  finding.updated_at = Date.now();
  await env.FINDINGS_KV.put(key, JSON.stringify(finding));
  
  return Response.json({ ok: true, finding });
}

async function handleTopEntities(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const limit = parseInt(url.searchParams.get('limit') || '50', 10);
  
  const entityDO = getEntityDO(env);
  const entities = await entityDO.getTopEntities(limit);
  
  return Response.json({ entities });
}

async function handleGetAlertConfig(env: Env): Promise<Response> {
  const config = await getAlertConfig(env);
  const safeConfig = { ...config, telegram_bot_token: config.telegram_bot_token?.slice(0, 10) + '...' };
  return Response.json(safeConfig);
}

async function handleSetAlertConfig(request: Request, env: Env): Promise<Response> {
  const config = await request.json() as AlertConfig;
  await env.RULES_KV.put('alert:config', JSON.stringify(config));
  return Response.json({ ok: true });
}

async function getAlertConfig(env: Env): Promise<AlertConfig> {
  const stored = await env.RULES_KV.get('alert:config', 'json') as AlertConfig | null;
  return stored || {
    telegram_bot_token: '',
    telegram_chat_id: '',
    alert_threshold: 30,
    cooldown_minutes: 60,
    enabled: false,
  };
}

async function handleAITriage(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
  const body = await request.json() as { finding_ids?: string; entity_ip?: string };
  
  let findings: StoredFinding[] = [];
  
  if (body.finding_ids) {
    const ids = body.finding_ids.split(',');
    for (const id of ids) {
      const f = await env.FINDINGS_KV.get(`finding:${id.trim()}`, 'json') as StoredFinding | null;
      if (f) findings.push(f);
    }
  } else if (body.entity_ip) {
    const list = await env.FINDINGS_KV.list({ prefix: 'finding:', limit: 1000 });
    for (const key of list.keys) {
      const f = await env.FINDINGS_KV.get(key.name, 'json') as StoredFinding | null;
      if (f && f.event.clientIP === body.entity_ip) findings.push(f);
    }
  } else {
    return Response.json({ error: 'Provide finding_ids or entity_ip' }, { status: 400 });
  }

  if (!findings.length) return Response.json({ error: 'No findings to triage' }, { status: 404 });

  const verdict = await callWorkersAI(env, findings);
  
  for (const f of findings) {
    f.ai_verdict = verdict.verdict;
    f.ai_confidence = verdict.confidence;
    f.ai_reason = verdict.reason;
    f.status = 'triaged';
    f.updated_at = Date.now();
    await env.FINDINGS_KV.put(`finding:${f.finding_id}`, JSON.stringify(f));
  }

  return Response.json({ triaged: findings.length, verdict });
}

async function callWorkersAI(env: Env, findings: StoredFinding[]): Promise<{ verdict: string; confidence: number; reason: string }> {
  const endpoint = env.AI_GATEWAY_ENDPOINT || `https://api.cloudflare.com/client/v4/accounts/${env.CF_ACCOUNT_ID}/ai/run/@cf/meta/llama-3.1-8b-instruct-fp8-fast`;
  
  const prompt = buildAIPrompt(findings);
  
  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 
        'Authorization': `Bearer ${env.CF_API_TOKEN}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ 
        messages: [{ role: 'user', content: prompt }],
        max_tokens: 500,
        temperature: 0.1,
      }),
    });
    
    const data = await res.json() as any;
    const response = data.result?.response || data.response || '';
    
    return parseAIResponse(response);
  } catch (e) {
    console.error(JSON.stringify({ level: 'error', event: 'ai_triage_failed', error: String(e) }));
    return { verdict: 'error', confidence: 0, reason: String(e) };
  }
}

function buildAIPrompt(findings: StoredFinding[]): string {
  const summary = findings.map(f => ({
    rule: f.rule_id,
    severity: f.severity,
    ip: f.event.clientIP,
    path: f.event.clientRequestPath,
    status: f.event.edgeResponseStatus,
    waf: f.event.wafAction ? `${f.event.wafAction}(${f.event.wafRuleMessage})` : 'none',
    matched: f.matched_value,
  }));
  
  return `Bạn là SOC analyst. Phân tích ${findings.length} findings từ Cloudflare WAF/HTTP logs.
Trả về JSON: { "verdict": "true_positive|false_positive|benign|suspicious", "confidence": 0-1, "reason": "..." }

Findings:
${JSON.stringify(summary, null, 2)}`;
}

function parseAIResponse(response: string): { verdict: string; confidence: number; reason: string } {
  try {
    const match = response.match(/\{[\s\S]*\}/);
    if (match) return JSON.parse(match[0]);
  } catch {}
  return { verdict: 'parse_failed', confidence: 0, reason: response.slice(0, 200) };
}

async function handleSyncRules(request: Request, env: Env): Promise<Response> {
  const { rules, baseline } = await request.json() as { rules: Rule[]; baseline: BaselineStat[] };
  await Promise.all([
    env.RULES_KV.put('rules:all', JSON.stringify(rules)),
    env.RULES_KV.put('baseline:all', JSON.stringify(baseline)),
  ]);
  if (baseline.length) {
    const baselineDO = getBaselineDO(env);
    for (const b of baseline) {
      const samples = generateSamples(b.median, b.iqr, b.n);
      await baselineDO.upsert(b.metric, samples);
    }
  }
  return Response.json({ ok: true, rules: rules.length, baseline: baseline.length });
}

function generateSamples(median: number, iqr: number, n: number): number[] {
  const samples: number[] = [];
  const sigma = iqr / 1.349;
  for (let i = 0; i < Math.min(n, 1000); i++) {
    const u1 = Math.random(), u2 = Math.random();
    const z = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
    samples.push(Math.max(0, median + z * sigma));
  }
  return samples;
}

function parseDuration(s: string): number {
  const m = s.match(/^(\d+)([hmd])$/);
  if (!m) return 3600000;
  const val = parseInt(m[1], 10);
  const unit = (m[2] ?? 'h') as 'h' | 'm' | 'd';
  const mult: Record<'h' | 'm' | 'd', number> = { h: 3600000, m: 60000, d: 86400000 };
  // @ts-ignore - unit is guaranteed to be valid key
  return val * (mult as Record<string, number>)[unit];
}

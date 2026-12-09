// src/rule-engine.ts
import { Rule, CFLogEvent, Finding, Enrichment, BaselineStat, ScoreContribution, Env } from './types';

const FAMILY_WEIGHTS: Record<ScoreContribution['family'], number> = {
  waf: 3, authfail: 1, recon: 2, perf_ttfb: 1, perf_resp: 1, perf_origin: 1, perf_dns: 1
};

const STAGE_RANK = { anomaly: 1, suspicious_activity: 2, potential_attack: 3 };

function evalFilter(event: CFLogEvent, filter: string): boolean {
  try {
    const fields = event as Record<string, unknown>;
    let jsFilter = filter
      .replace(/\.(\w+)/g, 'fields["$1"]')
      .replace(/==/g, '===')
      .replace(/!=/g, '!==')
      .replace(/test\(/g, 'test_regex(')
      .replace(/and/g, '&&')
      .replace(/or/g, '||');
    const test_regex = (str: unknown, pattern: string) => {
      if (typeof str !== 'string') return false;
      try { return new RegExp(pattern, 'i').test(str); } catch { return false; }
    };
    const fn = new Function('fields', 'test_regex', `return ${jsFilter};`);
    return fn(fields, test_regex);
  } catch {
    return false;
  }
}

function evalRegex(event: CFLogEvent, field: string, pattern: string, flags?: string): { matched: boolean; value: string } {
  const val = (event as Record<string, unknown>)[field];
  if (val === undefined) return { matched: false, value: '' };
  try {
    const re = new RegExp(pattern, flags);
    const m = String(val).match(re);
    return { matched: !!m, value: m?.[0] || '' };
  } catch {
    return { matched: false, value: '' };
  }
}

function evalThreshold(event: CFLogEvent, field: string, op: string, value: number): { matched: boolean; value: string } {
  const val = (event as Record<string, unknown>)[field];
  if (typeof val !== 'number') return { matched: false, value: '' };
  const ops: Record<string, (a: number, b: number) => boolean> = {
    '>': (a, b) => a > b, '>=': (a, b) => a >= b,
    '<': (a, b) => a < b, '<=': (a, b) => a <= b,
  };
  return { matched: ops[op]?.(val, value) || false, value: String(val) };
}

function evalStatistical(event: CFLogEvent, rule: Rule, baseline: BaselineStat | undefined): { matched: boolean; value: string } {
  if (!baseline || baseline.n < 100) return { matched: false, value: '' };
  const metricVal = (event as Record<string, unknown>)[rule.metric_field!];
  if (typeof metricVal !== 'number') return { matched: false, value: '' };
  const denom = Math.max(baseline.iqr / 1.349, 1);
  const z = (metricVal - baseline.median) / denom;
  const matched = z > (rule.threshold_multiplier || 3);
  return { matched, value: `z=${z.toFixed(2)} (val=${metricVal}, median=${baseline.median}, iqr=${baseline.iqr})` };
}

export async function runRules(
  event: CFLogEvent,
  rules: Rule[],
  baselineMap: Map<string, BaselineStat>,
  _env: Env
): Promise<Finding[]> {
  const findings: Finding[] = [];
  
  for (const rule of rules) {
    if (!rule.enabled) continue;
    
    let matched = false;
    let matchedValue = '';
    
    switch (rule.logic.type) {
      case 'jq_filter':
        matched = evalFilter(event, rule.logic.filter);
        if (matched) matchedValue = rule.logic.filter;
        break;
      case 'regex':
        ({ matched, value: matchedValue } = evalRegex(event, rule.logic.field, rule.logic.pattern, rule.logic.flags));
        break;
      case 'threshold':
        ({ matched, value: matchedValue } = evalThreshold(event, rule.logic.field, rule.logic.operator, rule.logic.value));
        break;
      case 'statistical': {
        const baseline = baselineMap.get(rule.baseline_metric!);
        ({ matched, value: matchedValue } = evalStatistical(event, rule, baseline));
        break;
      }
    }
    
    if (matched) {
      const enrichment = await enrichEvent(event);
      findings.push({
        rule_id: rule.id,
        rule_name: rule.name,
        severity: rule.severity,
        mitre: { technique_id: rule.technique_id, tactic: rule.tactic },
        event,
        matched_value: matchedValue,
        enrichment,
        dedup_key: makeDedupKey(rule.id, event.clientIP || 'unknown', event.window_start || Date.now()),
        score_contribution: mapRuleToScore(rule.id),
        window_start: event.window_start || Date.now(),
        window_end: event.window_end || Date.now(),
      });
    }
  }
  return findings;
}

function mapRuleToScore(ruleId: string): ScoreContribution {
  const map: Record<string, ScoreContribution> = {
    'DC-1': { family: 'waf', weight: FAMILY_WEIGHTS.waf, value: 1 },
    'DC-2': { family: 'authfail', weight: FAMILY_WEIGHTS.authfail, value: 1 },
    'DC-3': { family: 'recon', weight: FAMILY_WEIGHTS.recon, value: 1 },
    'DC-P1': { family: 'perf_ttfb', weight: FAMILY_WEIGHTS.perf_ttfb, value: 1 },
    'DC-P2': { family: 'perf_resp', weight: FAMILY_WEIGHTS.perf_resp, value: 1 },
    'DC-P3': { family: 'perf_origin', weight: FAMILY_WEIGHTS.perf_origin, value: 1 },
    'DC-P4': { family: 'perf_dns', weight: FAMILY_WEIGHTS.perf_dns, value: 1 },
  };
  return map[ruleId] || { family: 'recon', weight: 1, value: 1 };
}

async function enrichEvent(event: CFLogEvent): Promise<Enrichment> {
  return {
    geoip: { country: event.clientCountry || '', asn: event.clientASN ?? 0 },
    bot_score: event.botScore || 100,
    threat_intel: undefined,
  };
}

export function makeDedupKey(ruleId: string, ip: string, windowStart: number): string {
  const hourBucket = windowStart - (windowStart % 3600000);
  return `${ruleId}|${ip}|${hourBucket}`;
}

export function updateEntityScore(
  existing: { score: number; stages: Record<string, number>; last_seen: number; findings_count: number; first_seen: number } | null,
  findings: Finding[],
  now: number = Date.now()
): { score: number; stages: Record<string, number>; first_seen: number; last_seen: number; findings_count: number } {
  if (!findings.length) {
    return existing || { score: 0, stages: {}, first_seen: now, last_seen: now, findings_count: 0 };
  }

  let scoreAdd = 0;
  const allStages = new Set<string>();
  
  for (const f of findings) {
    scoreAdd += FAMILY_WEIGHTS[f.score_contribution.family] * Math.min(f.score_contribution.value, 50);
    if (f.severity === 'critical' || f.severity === 'high') allStages.add('potential_attack');
    else if (f.severity === 'medium') allStages.add('suspicious_activity');
    else allStages.add('anomaly');
  }

  const oldScore = existing?.score || 0;
  const oldStages = existing?.stages || {};
  const lastSeen = existing?.last_seen || now;
  const hoursDiff = (now - lastSeen) / 3600000;
  const decayed = oldScore * Math.pow(0.5, hoursDiff / 72);
  const newScore = Math.min(100, decayed + scoreAdd);

  const mergedStages = { ...oldStages };
  for (const s of allStages) {
    const r = STAGE_RANK[s as keyof typeof STAGE_RANK];
    if (r > (mergedStages[s] || 0)) mergedStages[s] = r;
  }

  return {
    score: newScore,
    stages: mergedStages,
    first_seen: existing?.first_seen || now,
    last_seen: now,
    findings_count: (existing?.findings_count || 0) + findings.length,
  };
}

export function computeZScore(value: number, baseline: BaselineStat, floor = 1): number | null {
  if (baseline.n < 100) return null;
  const denom = Math.max(baseline.iqr / 1.349, floor);
  if (denom === 0) return null;
  return (value - baseline.median) / denom;
}

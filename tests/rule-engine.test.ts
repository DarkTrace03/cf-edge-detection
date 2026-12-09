// tests/rule-engine.test.ts
import { describe, it, expect } from 'vitest';
import { runRules, computeZScore, updateEntityScore, makeDedupKey } from '../src/rule-engine';
import { Rule, CFLogEvent, Finding } from '../src/types';

const sampleEvent: CFLogEvent = {
  clientIP: '203.0.113.45',
  clientRequestPath: '/login',
  edgeResponseStatus: 401,
  wafAction: 'block',
  wafRuleMessage: 'SQL Injection Attempt',
  window_start: Date.now(),
  window_end: Date.now() + 300000,
};

const rules: Rule[] = [
  {
    id: 'DC-1', name: 'Exploit via WAF', technique_id: 'T1190', tactic: 'Initial Access',
    severity: 'high', logic: { type: 'jq_filter', filter: '.wafAction == "block" && (.wafRuleMessage | test("(?i)SQL"))' },
    enabled: true,
  },
  {
    id: 'DC-2', name: 'Auth Brute Force', technique_id: 'T1110.001', tactic: 'Credential Access',
    severity: 'high', logic: { type: 'jq_filter', filter: '.clientRequestPath == "/login" && .edgeResponseStatus >= 400 && .edgeResponseStatus < 500' },
    enabled: true,
  },
];

const mockFinding: Finding = {
  rule_id: 'DC-1',
  rule_name: 'Test',
  severity: 'low',
  mitre: { technique_id: 'T1190', tactic: 'Initial Access' },
  event: sampleEvent,
  matched_value: 'test',
  enrichment: { geoip: { country: 'US', asn: 123 }, bot_score: 100 },
  dedup_key: 'test',
  score_contribution: { family: 'waf', weight: 3, value: 1 },
  window_start: Date.now(),
  window_end: Date.now(),
};

describe('rule-engine', () => {
  it('matches DC-1 WAF SQLi', async () => {
    const findings = await runRules(sampleEvent, rules, new Map(), {} as any);
    expect(findings.some(f => f.rule_id === 'DC-1')).toBe(true);
  });

  it('matches DC-2 Auth brute force', async () => {
    const findings = await runRules(sampleEvent, rules, new Map(), {} as any);
    expect(findings.some(f => f.rule_id === 'DC-2')).toBe(true);
  });

  it('does not match disabled rule', async () => {
    const baseRule = rules[0]!;
    const disabled: Rule = {
      id: baseRule.id,
      name: baseRule.name,
      technique_id: baseRule.technique_id,
      tactic: baseRule.tactic,
      severity: baseRule.severity,
      logic: baseRule.logic,
      enabled: false,
    };
    const findings = await runRules(sampleEvent, [disabled], new Map(), {} as any);
    expect(findings).toHaveLength(0);
  });

  it('z-score computes correctly', () => {
    const baseline = { n: 1000, median: 100, iqr: 20, slot: 168, metric: 'ttfb_p99', updated_at: Date.now() };
    expect(computeZScore(160, baseline)).toBeCloseTo(4.04, 1);
    expect(computeZScore(100, baseline)).toBe(0);
  });

  it('entity score decays over 72h half-life when new findings arrive', () => {
    const existing = { score: 80, stages: { potential_attack: 3 }, last_seen: Date.now() - 72 * 3600000, findings_count: 5, first_seen: Date.now() - 72 * 3600000 };
    const updated = updateEntityScore(existing, [mockFinding], Date.now());
    expect(updated.score).toBeLessThan(80);
    expect(updated.score).toBeCloseTo(43, 0);
  });

  it('entity score does not decay without new findings', () => {
    const existing = { score: 80, stages: { potential_attack: 3 }, last_seen: Date.now() - 72 * 3600000, findings_count: 5, first_seen: Date.now() - 72 * 3600000 };
    const updated = updateEntityScore(existing, [], Date.now());
    expect(updated.score).toBe(80);
  });

  it('dedup key includes hour bucket', () => {
    const key1 = makeDedupKey('DC-1', '1.2.3.4', 1000000);
    const key2 = makeDedupKey('DC-1', '1.2.3.4', 1000000 + 1800000);
    const key3 = makeDedupKey('DC-1', '1.2.3.4', 1000000 + 3600000);
    expect(key1).toBe(key2);
    expect(key1).not.toBe(key3);
  });
});

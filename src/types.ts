// src/types.ts
import type { KVNamespace, DurableObjectNamespace, AnalyticsEngineDataset, ExecutionContext, ScheduledEvent } from '@cloudflare/workers-types';

export interface CFLogEvent {
  clientIP?: string;
  clientRequestPath?: string;
  clientRequestHTTPMethodName?: string;
  edgeResponseStatus?: number;
  edgeResponseBytes?: number;
  edgeTimeToFirstByteMs?: number;
  originResponseDurationMs?: number;
  edgeDnsResponseTimeMs?: number;
  wafAction?: string;
  wafRuleID?: string;
  wafRuleMessage?: string;
  wafAttackScore?: number;
  botScore?: number;
  clientASN?: number;
  clientCountry?: string;
  rayName?: string;
  datetime?: string;
  edgeTimeToFirstByteMsP50?: number;
  edgeTimeToFirstByteMsP90?: number;
  edgeTimeToFirstByteMsP95?: number;
  edgeTimeToFirstByteMsP99?: number;
  edgeResponseBytesP50?: number;
  edgeResponseBytesP90?: number;
  edgeResponseBytesP95?: number;
  edgeResponseBytesP99?: number;
  originResponseDurationMsP50?: number;
  originResponseDurationMsP90?: number;
  originResponseDurationMsP95?: number;
  originResponseDurationMsP99?: number;
  edgeDnsResponseTimeMsP50?: number;
  edgeDnsResponseTimeMsP90?: number;
  edgeDnsResponseTimeMsP95?: number;
  edgeDnsResponseTimeMsP99?: number;
  count?: number;
  zone_id?: string;
  window_start?: number;
  window_end?: number;
}

export interface Rule {
  id: string;
  name: string;
  technique_id: string;
  tactic: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  logic: RuleLogic;
  enabled: boolean;
  metric_field?: string;
  baseline_metric?: string;
  threshold_multiplier?: number;
}

export type RuleLogic =
  | { type: 'jq_filter'; filter: string }
  | { type: 'regex'; field: string; pattern: string; flags?: string }
  | { type: 'threshold'; field: string; operator: '>' | '<' | '>=' | '<='; value: number }
  | { type: 'statistical'; metric: string; baseline_key: string; sigma: number };

export interface Finding {
  rule_id: string;
  rule_name: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  mitre: { technique_id: string; tactic: string };
  event: CFLogEvent;
  matched_value: string;
  enrichment: Enrichment;
  dedup_key: string;
  score_contribution: ScoreContribution;
  window_start: number;
  window_end: number;
}

export interface ScoreContribution {
  family: 'waf' | 'authfail' | 'recon' | 'perf_ttfb' | 'perf_resp' | 'perf_origin' | 'perf_dns';
  weight: number;
  value: number;
}

export interface Enrichment {
  geoip: { country: string; city?: string; asn: number; asn_name?: string };
  bot_score: number;
  threat_intel?: { malicious: boolean; tags: string[]; source: string };
}

export interface BaselineStat {
  metric: string;
  slot: number;
  n: number;
  median: number;
  iqr: number;
  updated_at: number;
}

export interface EntityState {
  entity_type: 'ip';
  entity_key: string;
  score: number;
  stages: Record<string, number>;
  first_seen: number;
  last_seen: number;
  findings_count: number;
}

export interface StoredFinding extends Finding {
  finding_id: string;
  status: 'new' | 'triaged' | 'closed' | 'false_positive';
  ai_verdict?: string;
  ai_confidence?: number;
  ai_reason?: string;
  created_at: number;
  updated_at: number;
}

export interface AlertConfig {
  telegram_bot_token: string;
  telegram_chat_id: string;
  alert_threshold: number;
  cooldown_minutes: number;
  enabled: boolean;
}

export interface Env {
  RULES_KV: KVNamespace;
  TI_KV: KVNamespace;
  FINDINGS_KV: KVNamespace;
  DEDUP_DO: DurableObjectNamespace;
  BASELINE_DO: DurableObjectNamespace;
  ENTITY_DO: DurableObjectNamespace;
  ANALYTICS: AnalyticsEngineDataset;
  CF_API_TOKEN: string;
  CF_ACCOUNT_ID: string;
  CF_GRAPHQL_ENDPOINT: string;
  AI_GATEWAY_ENDPOINT?: string;
  ALERT_CONFIG: string;
  ZONE_TAG: string;
}

export type { ExecutionContext, ScheduledEvent };

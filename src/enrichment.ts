// src/enrichment.ts
import { CFLogEvent, Enrichment } from './types';
import type { KVNamespace } from '@cloudflare/workers-types';

export function enrichFromCFHeaders(event: CFLogEvent): Enrichment {
  return {
    geoip: {
      country: event.clientCountry || '',
      city: undefined,
      asn: event.clientASN ?? 0,
      asn_name: undefined,
    },
    bot_score: event.botScore ?? 100,
    threat_intel: undefined,
  };
}

export async function enrichThreatIntel(ip: string, kv: KVNamespace): Promise<Enrichment['threat_intel']> {
  const key = `ti:ip:${ip}`;
  const now = Date.now();
  const cached = await kv.get(key, 'json') as { malicious: boolean; tags: string[]; source: string; expires: number } | null;
  if (cached && cached.expires > now) return { malicious: cached.malicious, tags: cached.tags, source: cached.source };

  const malicious = isSuspiciousIP(ip);
  const result = { malicious, tags: malicious ? ['suspicious_ip'] : [], source: 'local_heuristic' };
  await kv.put(key, JSON.stringify({ ...result, expires: now + 24 * 3600 * 1000 }), { expirationTtl: 24 * 3600 });
  return result;
}

function isSuspiciousIP(ip: string): boolean {
  if (!ip) return false;
  if (/^10\./.test(ip) || /^192\.168\./.test(ip) || /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(ip) || /^127\./.test(ip)) return false;
  return false;
}

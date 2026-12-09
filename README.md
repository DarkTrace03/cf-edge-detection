# CF Edge Detection Engine

Cloudflare Worker detection engine cho SOC Sapo — chạy 100% trên edge, không self-host server.

## Rules (7 rules)

| ID | Name | Source | MITRE |
|----|------|--------|-------|
| DC-1 | Exploit via WAF | Firewall Events | T1190 |
| DC-2 | Auth Brute Force | HTTP Requests | T1110.001 |
| DC-3 | Recon / Secret Scan | HTTP Requests | T1005 |
| DC-P1 | TTFB Anomaly | HTTP Quantiles | T1498 |
| DC-P2 | Large Response | HTTP Quantiles | T1041 |
| DC-P3 | Origin Latency | HTTP Quantiles | T1498 |
| DC-P4 | DNS Latency | HTTP Quantiles | T1498 |

## Architecture (Poll GraphQL, no Logpush, no SIEM)

```
Cron Trigger (*/5 * * * *)
    → Worker scheduled()
    → Query Cloudflare GraphQL (HTTP + Firewall + Quantiles)
    → Rule Engine (ALL 7 rules, not first-match)
    → Enrichment (GeoIP, ASN, Threat Intel from KV)
    → Dedup DO (1h TTL)
    → Entity DO (score + decay 72h half-life)
    → Baseline DO (rolling 7-day window)
    → Findings KV (store + query)
    → Alert Telegram (webhook) if entity score >= threshold
    → AI Triage (Workers AI @cf/meta/llama-3.1-8b-instruct)
    → Report endpoints (/report, /admin/findings, /admin/entities)
```

## Free Tier Resources

| Resource | Limit | Usage |
|----------|-------|-------|
| Workers (Cron + HTTP) | 100k req/day | ~3k/day |
| KV (RULES, TI, FINDINGS) | 1 GB | ~50 MB |
| Durable Objects (3) | Included | ~few MB |
| Analytics Engine | 10M pts/month | ~500k/month |
| Workers AI (AI Triage) | 10k req/day | ~100/day |

## Deploy

```bash
# 1. Clone & install
git clone <your-repo>
cd cf-edge-detection
npm install

# 2. Create 3 KV namespaces
wrangler kv namespace create RULES_KV
wrangler kv namespace create TI_KV
wrangler kv namespace create FINDINGS_KV
# Copy IDs to wrangler.toml

# 3. Set secrets
wrangler secret put CF_API_TOKEN          # Cloudflare API token (Zone > Analytics > Read)
wrangler secret put CF_ACCOUNT_ID         # Cloudflare Account ID
wrangler secret put CF_GRAPHQL_ENDPOINT   # https://api.cloudflare.com/client/v4/graphql
# Optional: AI Gateway for Workers AI
wrangler secret put AI_GATEWAY_ENDPOINT   # https://gateway.ai.cloudflare.com/v1/.../workers-ai/run/@cf/meta/llama-3.1-8b-instruct-fp8-fast
wrangler secret put ZONE_TAG              # Cloudflare zone tag

# 4. Configure alert (via admin endpoint after deploy)
# curl -X PUT https://<worker>.workers.dev/admin/alert-config \
#   -H "Content-Type: application/json" \
#   -d '{"telegram_bot_token":"<BOT_TOKEN>","telegram_chat_id":"<CHAT_ID>","alert_threshold":30,"cooldown_minutes":60,"enabled":true}'

# 5. Sync rules
npm run sync:rules

# 6. Deploy
npm run deploy
```

## Test sau deploy

```bash
# 1. Manual detection run (test ngay)
curl -X POST https://cf-edge-detection.<subdomain>.workers.dev/admin/run-detection \
  -H "Content-Type: application/json" \
  -d '{"window_minutes":5}'

# 2. Check findings
curl https://cf-edge-detection.<subdomain>.workers.dev/admin/findings

# 3. Check top entities
curl https://cf-edge-detection.<subdomain>.workers.dev/admin/entities

# 4. SOC Report
curl https://cf-edge-detection.<subdomain>.workers.dev/report?since=1h

# 5. AI Triage on entity
curl -X POST https://cf-edge-detection.<subdomain>.workers.dev/admin/ai-triage \
  -H "Content-Type: application/json" \
  -d '{"entity_ip":"203.0.113.45"}'

# 6. View logs
wrangler tail
```

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Health check |
| `/admin/run-detection` | POST | Manual detection run |
| `/report?since=1h` | GET | SOC markdown report |
| `/admin/findings` | GET | List findings (filter: ip, status, limit, offset) |
| `/admin/findings` | PATCH | Update finding status |
| `/admin/entities` | GET | Top entities by score |
| `/admin/sync-rules` | POST | Sync rules + baseline from n8n |
| `/admin/alert-config` | GET/PUT | Get/set Telegram alert config |
| `/admin/ai-triage` | POST | AI triage on findings/entity |

## Mapping n8n → Worker

| n8n Node | Worker Equivalent |
|----------|-------------------|
| `Moi 5 phut` (cron) | `scheduled()` with `crons = ["*/5 * * * *"]` |
| `Tinh cua so` | `windowStart/windowEnd` alignment |
| `Dung truy van` (3 GraphQL) | `cf-graphql.ts` → `queryCloudflareGraphQL()` |
| `CF theo IP / CF waf / CF auth` | Merged in `queryCloudflareGraphQL()` |
| `Doc baseline` | `BaselineDO.getAll()` |
| `Cham diem` (DC-1..DC-3, DC-P1..P4) | `rule-engine.ts` → `runRules()` |
| `Cap nhat co giai doan` | `EntityDO` + `updateEntityScore()` |
| `Ghi finding` | `FINDINGS_KV` + `storeFindings()` |
| `Gui Telegram Alert` | `checkAndSendAlerts()` + `sendTelegramAlert()` |
| `AI Triage` | `/admin/ai-triage` + `callWorkersAI()` |
| `Bao cao` | `/report` + `/admin/findings` + `/admin/entities` |
| `Tinh baseline` (hourly) | `baselineDO.recomputeAll()` every hour |

## Baseline Sync (from n8n)

n8n baseline job (hourly) → POST to `/admin/sync-rules` with:
```json
{
  "rules": [...],
  "baseline": [
    {"metric": "ttfb_p99", "slot": 168, "n": 5000, "median": 120, "iqr": 40, "updated_at": 1702000000000},
    {"metric": "resp_bytes_p99", "slot": 168, "n": 5000, "median": 50000, "iqr": 20000, "updated_at": 1702000000000},
    {"metric": "origin_latency_p99", "slot": 168, "n": 5000, "median": 80, "iqr": 30, "updated_at": 1702000000000},
    {"metric": "dns_latency_p99", "slot": 168, "n": 5000, "median": 15, "iqr": 8, "updated_at": 1702000000000}
  ]
}
```

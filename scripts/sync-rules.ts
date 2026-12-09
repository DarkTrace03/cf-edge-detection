// scripts/sync-rules.ts
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { Rule, BaselineStat } from '../src/types';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function main() {
  const rulesPath = path.resolve(__dirname, '../src/rules/rules.json');
  const baselinePath = path.resolve(__dirname, '../src/rules/baseline.json');

  const rules = JSON.parse(fs.readFileSync(rulesPath, 'utf-8')) as Rule[];
  const baseline = JSON.parse(fs.readFileSync(baselinePath, 'utf-8')) as BaselineStat[];

  const accountId = process.env.CF_ACCOUNT_ID!;
  const apiToken = process.env.CF_API_TOKEN!;
  const namespaceId = process.env.RULES_KV_ID!;

  const url = `https://api.cloudflare.com/client/v4/accounts/${accountId}/storage/kv/namespaces/${namespaceId}/bulk`;

  const res = await fetch(url, {
    method: 'PUT',
    headers: { 'Authorization': `Bearer ${apiToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify([
      { key: 'rules:all', value: JSON.stringify(rules), expiration_ttl: 86400 * 30 },
      { key: 'baseline:all', value: JSON.stringify(baseline), expiration_ttl: 86400 * 30 },
    ]),
  });

  if (!res.ok) throw new Error(`Sync failed: ${res.status} ${await res.text()}`);
  console.log(`Synced ${rules.length} rules, ${baseline.length} baseline stats`);
}

main().catch(e => { console.error(e); process.exit(1); });

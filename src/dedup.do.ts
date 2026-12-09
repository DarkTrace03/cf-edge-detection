// src/dedup.do.ts
import type { SqlStorage, DurableObjectState } from '@cloudflare/workers-types';

export class DedupDO {
  private sql: SqlStorage;
  constructor(state: DurableObjectState, env: unknown) {
    this.sql = state.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS dedup (key TEXT PRIMARY KEY, expires_at INTEGER)`);
    this.sql.exec(`CREATE INDEX IF NOT EXISTS idx_expires ON dedup(expires_at)`);
  }

  async checkAndSet(key: string, ttlMs: number = 3600000): Promise<boolean> {
    const now = Date.now();
    this.sql.exec(`DELETE FROM dedup WHERE expires_at < ?`, now);
    const cursor = this.sql.exec(`SELECT 1 FROM dedup WHERE key = ?`, key);
    const rows = Array.from(cursor);
    if (rows.length > 0) return false;
    this.sql.exec(`INSERT INTO dedup (key, expires_at) VALUES (?, ?)`, key, now + ttlMs);
    return true;
  }
}

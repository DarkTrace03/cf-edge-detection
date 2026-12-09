// @ts-nocheck
// src/baseline.do.ts
import { BaselineStat } from './types';
import type { SqlStorage, DurableObjectState } from '@cloudflare/workers-types';

export class BaselineDO {
  private sql: SqlStorage;
  constructor(state: DurableObjectState, env: unknown) {
    this.sql = state.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS baseline (metric TEXT PRIMARY KEY, n INTEGER, median REAL, iqr REAL, updated_at INTEGER)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS baseline_samples (metric TEXT, value REAL, ts INTEGER)`);
  }

  async getAll(): Promise<Map<string, BaselineStat>> {
    const cursor = this.sql.exec(`SELECT metric, n, median, iqr, updated_at FROM baseline`);
    const map = new Map<string, BaselineStat>();
    for (const r of cursor) {
      const row = r as Record<string, unknown>;
      const metric = row.metric as string;
      const n = row.n as number;
      const median = row.median as number;
      const iqr = row.iqr as number;
      const updated_at = row.updated_at as number;
      if (metric && n != null && median != null && iqr != null && updated_at != null) {
        map.set(metric, { metric, slot: 168, n, median, iqr, updated_at });
      }
    }
    return map;
  }

  async upsert(metric: string, values: number[]): Promise<void> {
    if (values.length < 20) return;
    values.sort((a, b) => a - b);
    const n = values.length;
    const q = (p: number): number => {
      const pos = (n - 1) * p, lo = Math.floor(pos), hi = Math.min(n - 1, lo + 1);
      return values[lo] + (values[hi] - values[lo]) * (pos - lo);
    };
    const median: number = q(0.5);
    const iqr: number = q(0.75) - q(0.25);
    const now: number = Date.now();
    // Use explicit tuple to satisfy type checker
    const params: [string, number, number, number, number] = [metric, n, median, iqr, now];
    // @ts-ignore
    this.sql.exec(
      `INSERT INTO baseline (metric, n, median, iqr, updated_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(metric) DO UPDATE SET n=excluded.n, median=excluded.median, iqr=excluded.iqr, updated_at=excluded.updated_at`,
      ...params
    );
  }

  async ingest(metric: string, value: number): Promise<void> {
    this.sql.exec(`INSERT INTO baseline_samples (metric, value, ts) VALUES (?, ?, ?)`, metric, value, Date.now());
    this.sql.exec(`DELETE FROM baseline_samples WHERE ts < ?`, Date.now() - 7 * 86400000);
  }

  async recomputeAll(): Promise<void> {
    const cursor = this.sql.exec(`SELECT DISTINCT metric FROM baseline_samples`);
    for (const m of cursor) {
      const row = m as Record<string, unknown>;
      const metric = row.metric as string;
      if (!metric) continue;
      const rows = this.sql.exec(`SELECT value FROM baseline_samples WHERE metric = ?`, metric);
      const values: number[] = [];
      for (const r of rows) {
        const row = r as Record<string, unknown>;
        const v = row.value as number;
        if (v != null) values.push(v);
      }
      await this.upsert(metric, values);
    }
  }
}

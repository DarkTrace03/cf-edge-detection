// src/entity.do.ts
import { EntityState } from './types';
import type { SqlStorage, DurableObjectState } from '@cloudflare/workers-types';

export class EntityDO {
  private sql: SqlStorage;
  constructor(state: DurableObjectState, env: unknown) {
    this.sql = state.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS entity (
      entity_type TEXT, entity_key TEXT,
      score REAL, stages TEXT, first_seen INTEGER, last_seen INTEGER, findings_count INTEGER,
      PRIMARY KEY (entity_type, entity_key)
    )`);
  }

  async get(entityType: string, entityKey: string): Promise<EntityState | null> {
    const cursor = this.sql.exec(`SELECT * FROM entity WHERE entity_type = ? AND entity_key = ?`, entityType, entityKey);
    const rows = Array.from(cursor);
    if (rows.length === 0) return null;
    const r = rows[0] as Record<string, unknown>;
    return {
      entity_type: (r.entity_type as 'ip') || 'ip',
      entity_key: (r.entity_key as string) || '',
      score: (r.score as number) || 0,
      stages: JSON.parse((r.stages as string) || '{}'),
      first_seen: (r.first_seen as number) || 0,
      last_seen: (r.last_seen as number) || 0,
      findings_count: (r.findings_count as number) || 0,
    };
  }

  async upsert(state: EntityState): Promise<void> {
    this.sql.exec(
      `INSERT INTO entity (entity_type, entity_key, score, stages, first_seen, last_seen, findings_count)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(entity_type, entity_key) DO UPDATE SET
         score=excluded.score, stages=excluded.stages, last_seen=excluded.last_seen, findings_count=excluded.findings_count`,
      state.entity_type, state.entity_key, state.score, JSON.stringify(state.stages),
      state.first_seen, state.last_seen, state.findings_count
    );
  }

  async getTopEntities(limit: number = 100): Promise<EntityState[]> {
    const cursor = this.sql.exec(`SELECT * FROM entity ORDER BY score DESC LIMIT ?`, limit);
    const entities: EntityState[] = [];
    for (const r of cursor) {
      const row = r as Record<string, unknown>;
      const entity_type = (row.entity_type as 'ip') || 'ip';
      const entity_key = (row.entity_key as string) || '';
      const score = (row.score as number) || 0;
      const stages = JSON.parse((row.stages as string) || '{}');
      const first_seen = (row.first_seen as number) || 0;
      const last_seen = (row.last_seen as number) || 0;
      const findings_count = (row.findings_count as number) || 0;
      entities.push({ entity_type, entity_key, score, stages, first_seen, last_seen, findings_count });
    }
    return entities;
  }
}

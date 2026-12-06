// =============================================================================
// Optional PostgreSQL usage backend
//
// A write-behind copy of the local token-usage ledger, for installations that
// keep usage/quota in PostgreSQL. It is entirely optional: the app never imports
// `pg` at build time, the connection string comes from IEXA_DATABASE_URL only,
// and every failure degrades to the local ledger instead of changing a response.
//
// Expected table (created by the operator, not by this class):
//   CREATE TABLE iexa_usage (
//     ts timestamptz NOT NULL, session_id text NOT NULL, profile_id text NOT NULL,
//     provider text NOT NULL, model text NOT NULL,
//     input_tokens bigint NOT NULL, output_tokens bigint NOT NULL, requests integer NOT NULL
//   );
// =============================================================================

export interface UsageSample {
  ts?: number;
  sessionId: string;
  profileId: string;
  provider: string;
  model: string;
  inputTokens: number;
  outputTokens: number;
  requests?: number;
}

export interface UsageAggregate {
  profileId: string;
  provider: string;
  model: string;
  inputTokens: number;
  outputTokens: number;
  requests: number;
}

function loadPg(): { Pool: new (config: Record<string, unknown>) => any } {
  try { return require('pg'); }
  catch { throw new Error('PostgreSQL 用量后端需要可选依赖 pg：在 IEXA 目录运行 npm install pg 后再启用 IEXA_DATABASE_URL。'); }
}

export class PostgresUsageStore {
  private pool?: any;
  private closed = false;
  constructor(private readonly env: NodeJS.ProcessEnv = process.env) {}

  configured(): boolean { return !!String(this.env.IEXA_DATABASE_URL || '').trim(); }

  private get connection(): any {
    if (!this.configured()) throw new Error('未配置 IEXA_DATABASE_URL，PostgreSQL 用量后端未启用。');
    if (!this.pool) {
      const pg = loadPg();
      this.pool = new pg.Pool({ connectionString: String(this.env.IEXA_DATABASE_URL), max: 2, connectionTimeoutMillis: 5_000, idleTimeoutMillis: 30_000 });
    }
    return this.pool;
  }

  async record(sample: UsageSample): Promise<void> {
    if (!this.configured() || this.closed) return;
    try {
      await this.connection.query(
        'INSERT INTO iexa_usage (ts, session_id, profile_id, provider, model, input_tokens, output_tokens, requests) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)',
        [new Date(sample.ts ?? Date.now()), sample.sessionId, sample.profileId, sample.provider, sample.model,
          Math.max(0, Number(sample.inputTokens) || 0), Math.max(0, Number(sample.outputTokens) || 0), Math.max(1, Number(sample.requests) || 1)],
      );
    } catch { /* the local ledger remains authoritative; a write-behind failure is not a turn failure */ }
  }

  async summary(options: { since?: number; limit?: number } = {}): Promise<UsageAggregate[]> {
    const limit = Math.min(Math.max(1, Number(options.limit) || 100), 1_000);
    const since = new Date(Number(options.since) > 0 ? Number(options.since) : Date.now() - 30 * 86_400_000);
    const result = await this.connection.query(
      'SELECT profile_id, provider, model, SUM(input_tokens) AS input_tokens, SUM(output_tokens) AS output_tokens, SUM(requests) AS requests FROM iexa_usage WHERE ts >= $1 GROUP BY profile_id, provider, model ORDER BY SUM(requests) DESC LIMIT $2',
      [since, limit],
    );
    return (result.rows || []).map((row: Record<string, unknown>) => ({
      profileId: String(row.profile_id || ''), provider: String(row.provider || ''), model: String(row.model || ''),
      inputTokens: Number(row.input_tokens) || 0, outputTokens: Number(row.output_tokens) || 0, requests: Number(row.requests) || 0,
    }));
  }

  async close(): Promise<void> {
    this.closed = true;
    const pool = this.pool;
    this.pool = undefined;
    if (pool) await pool.end().catch(() => {});
  }
}

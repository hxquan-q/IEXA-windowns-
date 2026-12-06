// =============================================================================
// Pentest traffic recording
//
// Native counterpart of ARTEX traffic records: bounded request/response snapshots
// produced by the authorized scan tools and the local interception proxy. Header
// values that identify a caller (Authorization, Cookie, Proxy-Authorization,
// Set-Cookie) are redacted before storage; bodies keep only a short prefix.
// =============================================================================
import * as path from 'path';
import { createHash } from 'crypto';
import { JsonStore } from '../persistence/JsonStore';

export interface TrafficRecord {
  id: string;
  ts: number;
  sessionId: string;
  method: string;
  url: string;
  status: number;
  requestHeaders: Record<string, string>;
  responseHeaders: Record<string, string>;
  requestBody: string;
  responseBody: string;
  requestBytes: number;
  responseBytes: number;
  source: 'scan' | 'proxy' | 'manual';
}

export interface TrafficInput {
  sessionId: string;
  method: string;
  url: string;
  status: number;
  requestHeaders?: Record<string, unknown>;
  responseHeaders?: Record<string, unknown>;
  requestBody?: string;
  responseBody?: string;
  source?: TrafficRecord['source'];
  ts?: number;
}

const MAX_RECORDS = 2_000;
const MAX_BODY = 4_096;
const MAX_HEADER = 300;
const SECRET_HEADERS = new Set(['authorization', 'cookie', 'set-cookie', 'proxy-authorization', 'x-api-key']);

const digest = (value: string) => createHash('sha256').update(value).digest('hex').slice(0, 16);
const truncate = (value: unknown, max: number) => String(value ?? '').slice(0, max);

/** Keep protocol shape while removing credentials and cookie values. */
export function redactHeaders(headers: Record<string, unknown> | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [rawName, rawValue] of Object.entries(headers || {})) {
    const name = rawName.toLowerCase().slice(0, 80);
    const value = Array.isArray(rawValue) ? rawValue.join(', ') : String(rawValue ?? '');
    result[name] = SECRET_HEADERS.has(name) ? `[redacted ${digest(value)}]` : truncate(value, MAX_HEADER);
  }
  return result;
}

function validate(records: unknown, root: string): TrafficRecord[] {
  const invalid = (): never => { throw new Error(`流量记录存档结构异常，原文件已保留（${root.slice(0, 8)}）。`); };
  if (!Array.isArray(records) || records.length > MAX_RECORDS) return invalid();
  for (const record of records) {
    if (!record || typeof record !== 'object' || Array.isArray(record)) return invalid();
    const item = record as TrafficRecord;
    if (typeof item.id !== 'string' || !item.id || typeof item.url !== 'string' || !item.url) return invalid();
    if (!['scan', 'proxy', 'manual'].includes(item.source)) return invalid();
  }
  return records as TrafficRecord[];
}

export class TrafficStore {
  private readonly store: JsonStore<TrafficRecord[]>;
  constructor(private readonly root: string, private readonly directory: string) {
    this.store = new JsonStore(TrafficStore.pathFor(directory, root), () => []);
  }

  static pathFor(directory: string, rootSessionId: string): string {
    return path.join(directory, `${digest(rootSessionId)}.json`);
  }

  static read(directory: string, rootSessionId: string): TrafficRecord[] {
    const store = new JsonStore<TrafficRecord[]>(TrafficStore.pathFor(directory, rootSessionId), () => []);
    const loaded = store.loadSync();
    return loaded ? validate(loaded, rootSessionId) : [];
  }

  private readAll(): TrafficRecord[] {
    const loaded = this.store.loadSync();
    return loaded ? validate(loaded, this.root) : [];
  }

  append(input: TrafficInput): TrafficRecord {
    const url = String(input.url || '').trim();
    if (!url) throw new Error('流量 URL 不能为空。');
    const records = this.readAll();
    if (records.length >= MAX_RECORDS) records.splice(0, records.length - MAX_RECORDS + 1);
    const record: TrafficRecord = {
      id: `traffic_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`,
      ts: input.ts ?? Date.now(), sessionId: input.sessionId, method: String(input.method || 'GET').toUpperCase().slice(0, 12),
      url: url.slice(0, 2_000), status: Number(input.status) || 0,
      requestHeaders: redactHeaders(input.requestHeaders), responseHeaders: redactHeaders(input.responseHeaders),
      requestBody: truncate(input.requestBody, MAX_BODY), responseBody: truncate(input.responseBody, MAX_BODY),
      requestBytes: Buffer.byteLength(String(input.requestBody || '')), responseBytes: Buffer.byteLength(String(input.responseBody || '')),
      source: input.source || 'manual',
    };
    records.push(record);
    this.store.saveSync(records);
    return { ...record };
  }

  list(limit = 20): TrafficRecord[] {
    return this.readAll().slice(-Math.min(Math.max(1, limit), 100)).map(record => ({ ...record }));
  }

  get(id: string): TrafficRecord | undefined {
    const record = this.readAll().find(item => item.id === id);
    return record ? { ...record } : undefined;
  }

  format(limit = 20): string {
    const records = this.list(limit);
    if (!records.length) return '(还没有流量记录；扫描、代理与浏览器请求会记录脱敏摘要。)';
    return `# 流量记录（最近 ${records.length} 条）\n\n| id | 时间 (UTC) | 来源 | 方法 | 状态 | URL | 请求 | 响应 |\n|---|---|---|---|---:|---|---:|---:|\n${records.map(record => `| \`${record.id}\` | ${new Date(record.ts).toISOString().slice(0, 19).replace('T', ' ')} | ${record.source} | ${record.method} | ${record.status} | ${record.url.replace(/\|/g, '\\|').slice(0, 160)} | ${record.requestBytes}B | ${record.responseBytes}B |`).join('\n')}\n\n凭据类请求头已脱敏；正文只保留前缀。用 traffic action=get id=… 查看单条。`;
  }
}

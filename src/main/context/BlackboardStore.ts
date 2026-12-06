// =============================================================================
// Shared blackboard
//
// One bounded, durable note board per root session. Parent and child agents share
// it to pass confirmed facts, decisions and task outcomes without copying whole
// transcripts; entries are append-only with an author and a kind, and never hold
// credentials. Children inherit the root board through the shared runtime.
// =============================================================================
import * as path from 'path';
import { createHash } from 'crypto';
import { JsonStore } from '../persistence/JsonStore';

export type BlackboardKind = 'note' | 'fact' | 'decision' | 'task' | 'finding';

export interface BlackboardEntry {
  id: string;
  ts: number;
  author: string;
  kind: BlackboardKind;
  content: string;
}

const MAX_ENTRIES = 200;
const MAX_CONTENT = 4_000;
const KINDS: BlackboardKind[] = ['note', 'fact', 'decision', 'task', 'finding'];
const digest = (value: string) => createHash('sha256').update(value).digest('hex').slice(0, 16);

function validate(entries: unknown, root: string): BlackboardEntry[] {
  const invalid = (): never => { throw new Error(`黑板存档结构异常，原文件已保留（${root.slice(0, 8)}）。`); };
  if (!Array.isArray(entries) || entries.length > MAX_ENTRIES) return invalid();
  const ids = new Set<string>();
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return invalid();
    const item = entry as BlackboardEntry;
    if (typeof item.id !== 'string' || !item.id || ids.has(item.id)) return invalid();
    if (!Number.isFinite(item.ts) || typeof item.author !== 'string' || !item.author) return invalid();
    if (!KINDS.includes(item.kind) || typeof item.content !== 'string' || !item.content || item.content.length > MAX_CONTENT) return invalid();
    ids.add(item.id);
  }
  return entries as BlackboardEntry[];
}

export class BlackboardStore {
  private readonly store: JsonStore<BlackboardEntry[]>;
  constructor(private readonly root: string, private readonly directory: string) {
    this.store = new JsonStore(BlackboardStore.pathFor(directory, root), () => []);
  }

  static pathFor(directory: string, rootSessionId: string): string {
    return path.join(directory, `${digest(rootSessionId)}.json`);
  }

  private readAll(): BlackboardEntry[] {
    const loaded = this.store.loadSync();
    return loaded ? validate(loaded, this.root) : [];
  }

  static read(directory: string, rootSessionId: string): BlackboardEntry[] {
    const store = new JsonStore<BlackboardEntry[]>(BlackboardStore.pathFor(directory, rootSessionId), () => []);
    const loaded = store.loadSync();
    return loaded ? validate(loaded, rootSessionId) : [];
  }

  set(author: string, content: unknown, kind: BlackboardKind = 'note'): BlackboardEntry {
    const text = String(content || '').trim();
    if (!text) throw new Error('黑板内容不能为空。');
    if (text.length > MAX_CONTENT) throw new Error(`黑板内容不能超过 ${MAX_CONTENT} 字符；把大段材料用 file_write 落盘后写路径。`);
    if (!KINDS.includes(kind)) throw new Error(`kind 只能是 ${KINDS.join(' / ')}。`);
    const entries = this.readAll();
    if (entries.length >= MAX_ENTRIES) throw new Error(`黑板条目不能超过 ${MAX_ENTRIES} 条；先清理旧结论。`);
    const entry: BlackboardEntry = { id: `bb_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`, ts: Date.now(), author, kind, content: text };
    entries.push(entry);
    this.store.saveSync(entries);
    return { ...entry };
  }

  list(): BlackboardEntry[] { return this.readAll().map(entry => ({ ...entry })); }

  clear(): number {
    const entries = this.readAll();
    this.store.saveSync([]);
    return entries.length;
  }

  format(): string {
    const entries = this.readAll();
    if (!entries.length) return '(黑板还没有内容；用 blackboard action=set 写入共享结论。)';
    return `# 共享黑板（${entries.length} 条）\n\n| 时间 (UTC) | 作者 | 类型 | 内容 |\n|---|---|---|---|\n${entries.map(entry => `| ${new Date(entry.ts).toISOString().slice(0, 19).replace('T', ' ')} | \`${entry.author.slice(0, 8)}\` | ${entry.kind} | ${entry.content.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').slice(0, 1000)} |`).join('\n')}`;
  }
}

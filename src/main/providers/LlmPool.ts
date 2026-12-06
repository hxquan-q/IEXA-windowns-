// =============================================================================
// LLM pool
//
// Native counterpart of ARTEX's llmpool: a durable roster of model profiles with
// passive health (success/failure counters) and an explicit health-check mark.
// Selection prefers a healthy profile with the fewest failures, then an unknown
// one; it never silently substitutes a different model without telling the tool
// result. Members are metadata only; credentials stay in the profile store.
// =============================================================================
import * as path from 'path';
import { JsonStore } from '../persistence/JsonStore';

export type PoolHealth = 'unknown' | 'healthy' | 'unhealthy';

export interface PoolMember {
  profileId: string;
  model: string;
  health: PoolHealth;
  successes: number;
  failures: number;
  lastCheckedAt?: number;
  lastError?: string;
  updatedAt: number;
}

export interface LlmPoolState { version: 1; members: PoolMember[]; }

const MAX_MEMBERS = 64;
const MAX_ERROR = 300;

function validate(value: unknown): LlmPoolState {
  const invalid = (): never => { throw new Error('LLM 池存档结构异常，原文件已保留。'); };
  if (!value || typeof value !== 'object' || Array.isArray(value)) return invalid();
  const state = value as LlmPoolState;
  if (state.version !== 1 || !Array.isArray(state.members) || state.members.length > MAX_MEMBERS) return invalid();
  const ids = new Set<string>();
  for (const member of state.members) {
    if (!member || typeof member.profileId !== 'string' || !member.profileId || ids.has(member.profileId)) return invalid();
    if (!['unknown', 'healthy', 'unhealthy'].includes(member.health)) return invalid();
    if (!Number.isFinite(member.updatedAt)) return invalid();
    ids.add(member.profileId);
  }
  return state;
}

export class LlmPool {
  private readonly store: JsonStore<LlmPoolState | null>;
  constructor(private readonly file: string) {
    this.store = new JsonStore(file, () => null);
  }

  private load(): LlmPoolState {
    const loaded = this.store.loadSync();
    return loaded ? validate(loaded) : { version: 1, members: [] };
  }

  list(): PoolMember[] { return this.load().members.map(member => ({ ...member })); }

  add(profileId: string, model: string): PoolMember {
    const id = String(profileId || '').trim();
    if (!id) throw new Error('profileId 不能为空。');
    const state = this.load();
    const existing = state.members.find(member => member.profileId === id);
    if (existing) { existing.model = String(model || existing.model).slice(0, 120); existing.updatedAt = Date.now(); this.store.saveSync(state); return { ...existing }; }
    if (state.members.length >= MAX_MEMBERS) throw new Error(`LLM 池成员不能超过 ${MAX_MEMBERS} 个。`);
    const member: PoolMember = { profileId: id, model: String(model || '').slice(0, 120), health: 'unknown', successes: 0, failures: 0, updatedAt: Date.now() };
    state.members.push(member);
    this.store.saveSync(state);
    return { ...member };
  }

  mark(profileId: string, health: PoolHealth, note?: string): PoolMember {
    const state = this.load();
    const member = state.members.find(item => item.profileId === profileId);
    if (!member) throw new Error(`LLM 池里没有 ${profileId}；先用 action=add 添加。`);
    if (!['unknown', 'healthy', 'unhealthy'].includes(health)) throw new Error('health 只能是 unknown / healthy / unhealthy。');
    member.health = health;
    member.lastCheckedAt = Date.now();
    member.updatedAt = Date.now();
    if (note !== undefined) member.lastError = String(note).slice(0, MAX_ERROR) || undefined;
    if (health === 'healthy') member.failures = 0;
    this.store.saveSync(state);
    return { ...member };
  }

  /** Record a provider outcome so the pool reflects real availability. */
  record(profileId: string, success: boolean, note?: string): void {
    const state = this.load();
    const member = state.members.find(item => item.profileId === profileId);
    if (!member) return;
    if (success) { member.successes += 1; member.health = 'healthy'; member.lastError = undefined; }
    else { member.failures += 1; member.health = member.failures >= 3 ? 'unhealthy' : member.health; member.lastError = String(note || '').slice(0, MAX_ERROR) || undefined; }
    member.updatedAt = Date.now();
    this.store.saveSync(state);
  }

  select(preferred?: string): PoolMember | null {
    const members = this.load().members;
    if (!members.length) return null;
    const preferredMember = preferred ? members.find(member => member.profileId === preferred) : undefined;
    if (preferredMember && preferredMember.health !== 'unhealthy') return { ...preferredMember };
    return [...members].sort((a, b) => {
      const rank = (member: PoolMember) => member.health === 'healthy' ? 0 : member.health === 'unknown' ? 1 : 2;
      return rank(a) - rank(b) || a.failures - b.failures || a.updatedAt - b.updatedAt;
    })[0] || null;
  }

  format(): string {
    const members = this.load().members;
    if (!members.length) return '(LLM 池为空；action=add 添加 profile。健康状态来自被动成功/失败计数与显式标记。)';
    return `# LLM 池（${members.length}）\n\n| Profile | 模型 | 健康 | 成功 | 失败 | 最近错误 |\n|---|---|---|---:|---:|---|\n${members.map(member => `| \`${member.profileId}\` | ${member.model || '—'} | ${member.health} | ${member.successes} | ${member.failures} | ${(member.lastError || '—').replace(/\|/g, '\\|').slice(0, 120)} |`).join('\n')}\n\n选择时优先 healthy、失败最少；unhealthy 不会静默替换模型。`;
  }
}

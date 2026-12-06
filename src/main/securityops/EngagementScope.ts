// =============================================================================
// Authorized engagement scope
//
// Active security tools (scan / web probe) refuse to run until the
// user has declared, per root session, which targets they own or are explicitly
// authorized to test. The scope is a durable declaration, not proof of authority:
// tools still bound attempts, rate and target lists so this can never turn into
// mass targeting or denial of service. Expiry keeps stale authorization from
// outliving the engagement.
// =============================================================================
import * as path from 'path';
import { JsonStore } from '../persistence/JsonStore';

export const SECURITY_CAPABILITIES = ['scan', 'web', 'exploit', 'defense'] as const;
export type SecurityCapability = (typeof SECURITY_CAPABILITIES)[number];

export interface EngagementScope {
  version: 1;
  rootSessionId: string;
  statement: string;
  targets: string[];
  capabilities: SecurityCapability[];
  maxRequestsPerSecond: number;
  expiresAt: number;
  createdAt: number;
  updatedAt: number;
}

const MAX_TARGETS = 32;
const MAX_STATEMENT = 500;
const MIN_STATEMENT = 10;

export function normalizeHost(value: string): string | null {
  const raw = String(value || '').trim();
  if (!raw || /\s/.test(raw)) return null;
  if (/^https?:\/\//i.test(raw)) {
    try {
      const url = new URL(raw);
      if (url.username || url.password) return null;
      return url.hostname.replace(/\.$/, '').toLowerCase();
    } catch { return null; }
  }
  if (raw.includes('://')) return null;
  const host = raw.replace(/\.$/, '').toLowerCase();
  if (host.startsWith('*.')) return host.length > 2 ? host : null;
  if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(host)) return host;
  if (host.includes('/')) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return host;
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(host) ? host : null;
}

function ipv4(value: string): number | null {
  const parts = value.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    const byte = Number(part);
    if (!Number.isInteger(byte) || byte < 0 || byte > 255) return null;
    result = (result * 256) + byte;
  }
  return result;
}

function inCidr(host: string, rule: string): boolean {
  const [network, bitsText] = rule.split('/');
  const bits = Number(bitsText);
  const ip = ipv4(host);
  const base = ipv4(network || '');
  if (ip === null || base === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return ((ip & mask) >>> 0) === ((base & mask) >>> 0);
}

/** True when the declared scope covers this target (exact, subdomain or CIDR). */
export function scopeCovers(target: string, rule: string): boolean {
  const host = normalizeHost(target);
  const scope = normalizeHost(rule);
  if (!host || !scope) return false;
  if (scope.includes('/')) return inCidr(host, scope);
  if (scope.startsWith('*.')) {
    const base = scope.slice(2);
    return host === base || host.endsWith(`.${base}`);
  }
  return host === scope;
}

export interface EngagementScopeOptions {
  directory: string;
  rootSessionId: string;
  now?: () => number;
}

export class EngagementScopeStore {
  private readonly store: JsonStore<EngagementScope | null>;
  private readonly now: () => number;

  constructor(private readonly options: EngagementScopeOptions) {
    this.now = options.now ?? Date.now;
    this.store = new JsonStore(EngagementScopeStore.pathFor(options.directory, options.rootSessionId), () => null);
  }

  static pathFor(directory: string, rootSessionId: string): string {
    const name = encodeURIComponent(rootSessionId || 'default').replace(/%/g, '_');
    return path.join(directory, `${name}.json`);
  }

  static read(directory: string, rootSessionId: string): EngagementScope | null {
    const store = new JsonStore<EngagementScope | null>(EngagementScopeStore.pathFor(directory, rootSessionId), () => null);
    const scope = store.loadSync();
    return scope && scope.version === 1 ? scope : null;
  }

  get(): EngagementScope | null {
    const scope = this.store.loadSync();
    return scope && scope.version === 1 ? scope : null;
  }

  set(input: Record<string, unknown>): EngagementScope {
    const now = this.now();
    const statement = String(input.statement || '').trim();
    if (statement.length < MIN_STATEMENT || statement.length > MAX_STATEMENT) {
      throw new Error(`必须用一句话说明授权来源与范围（${MIN_STATEMENT}–${MAX_STATEMENT} 字符），例如：已获授权对自有测试环境做安全评估。`);
    }
    const rawTargets = Array.isArray(input.targets) ? input.targets : [];
    if (!rawTargets.length || rawTargets.length > MAX_TARGETS) throw new Error(`targets 必须包含 1–${MAX_TARGETS} 个目标。`);
    const targets: string[] = [];
    for (const raw of rawTargets) {
      if (typeof raw !== 'string') throw new Error('每个目标必须是字符串（主机名、IP、CIDR 或 URL）。');
      if (/^https?:\/\//i.test(raw)) {
        try {
          const url = new URL(raw);
          if (url.username || url.password) throw new Error('目标 URL 不能带凭据；把凭据从授权范围中移除。');
        } catch (error) {
          if ((error as Error).message.includes('不能带凭据')) throw error;
        }
      }
      const host = normalizeHost(raw);
      if (!host) throw new Error(`目标无效：「${String(raw).slice(0, 80)}」。只接受主机名、IPv4、CIDR 或 http(s) URL，且不能带凭据。`);
      if (!targets.includes(host)) targets.push(host);
    }
    const rawCapabilities = Array.isArray(input.capabilities) ? input.capabilities : ['scan', 'web', 'defense'];
    const capabilities: SecurityCapability[] = [];
    for (const raw of rawCapabilities) {
      if (!SECURITY_CAPABILITIES.includes(raw as SecurityCapability)) throw new Error(`能力只能是 ${SECURITY_CAPABILITIES.join(' / ')}。`);
      if (!capabilities.includes(raw as SecurityCapability)) capabilities.push(raw as SecurityCapability);
    }
    const maxRequestsPerSecond = Number(input.max_requests_per_second ?? 5);
    if (!Number.isInteger(maxRequestsPerSecond) || maxRequestsPerSecond < 1 || maxRequestsPerSecond > 20) {
      throw new Error('max_requests_per_second 必须是 1–20 的整数。');
    }
    const minutes = Number(input.expires_in_minutes ?? 120);
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440) throw new Error('expires_in_minutes 必须是 1–1440 的整数。');
    const previous = this.get();
    const scope: EngagementScope = {
      version: 1, rootSessionId: this.options.rootSessionId, statement, targets, capabilities,
      maxRequestsPerSecond, expiresAt: now + minutes * 60_000,
      createdAt: previous?.createdAt ?? now, updatedAt: now,
    };
    this.store.saveSync(scope);
    return scope;
  }

  clear(): boolean {
    if (!this.get()) return false;
    this.store.saveSync(null);
    return true;
  }

  /** Throws unless a live scope declares this capability (local defensive scans). */
  authorizeCapability(capability: SecurityCapability): EngagementScope {
    const scope = this.get();
    if (!scope) throw new Error('未声明授权范围：先运行 security_scope action=set，写清授权来源、目标与允许的能力。');
    if (scope.expiresAt <= this.now()) throw new Error('授权范围已过期；确认任务仍在授权窗口内后重新 security_scope set。');
    if (!scope.capabilities.includes(capability)) throw new Error(`授权范围未包含 ${capability} 能力；确需时重新声明目标与能力。`);
    return scope;
  }

  /** Throws unless the target and capability are explicitly in the live scope. */
  authorize(target: string, capability: SecurityCapability): EngagementScope {
    const scope = this.get();
    if (!scope) throw new Error('未声明授权范围：先运行 security_scope action=set，写清授权来源、目标与允许的能力。');
    if (scope.expiresAt <= this.now()) throw new Error('授权范围已过期；确认任务仍在授权窗口内后重新 security_scope set。');
    if (!scope.capabilities.includes(capability)) throw new Error(`授权范围未包含 ${capability} 能力；确需时重新声明目标与能力。`);
    if (!scope.targets.some(rule => scopeCovers(target, rule))) {
      throw new Error(`目标不在已声明范围内：${String(target).slice(0, 120)}。先确认授权，再用 security_scope set 添加该目标。`);
    }
    return scope;
  }

  format(scope: EngagementScope | null = this.get()): string {
    if (!scope) return '(本对话还没有授权范围；先 security_scope action=set。没有范围，扫描/探针/爆破工具都会拒绝执行。)';
    const remaining = Math.max(0, Math.round((scope.expiresAt - this.now()) / 60_000));
    return `# 授权范围\n\n- 授权说明：${scope.statement}\n- 目标：${scope.targets.map(target => `\`${target}\``).join('、')}\n- 能力：${scope.capabilities.join(' / ')}\n- 速率上限：${scope.maxRequestsPerSecond} 请求/秒\n- 剩余：${remaining} 分钟\n\n这是授权声明，不是权限提升；范围外的目标会被工具拒绝。`;
  }
}

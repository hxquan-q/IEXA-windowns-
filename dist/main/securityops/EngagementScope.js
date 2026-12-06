"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.EngagementScopeStore = exports.SECURITY_CAPABILITIES = void 0;
exports.normalizeHost = normalizeHost;
exports.scopeCovers = scopeCovers;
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
const path = __importStar(require("path"));
const JsonStore_1 = require("../persistence/JsonStore");
exports.SECURITY_CAPABILITIES = ['scan', 'web', 'exploit', 'defense'];
const MAX_TARGETS = 32;
const MAX_STATEMENT = 500;
const MIN_STATEMENT = 10;
function normalizeHost(value) {
    const raw = String(value || '').trim();
    if (!raw || /\s/.test(raw))
        return null;
    if (/^https?:\/\//i.test(raw)) {
        try {
            const url = new URL(raw);
            if (url.username || url.password)
                return null;
            return url.hostname.replace(/\.$/, '').toLowerCase();
        }
        catch {
            return null;
        }
    }
    if (raw.includes('://'))
        return null;
    const host = raw.replace(/\.$/, '').toLowerCase();
    if (host.startsWith('*.'))
        return host.length > 2 ? host : null;
    if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(host))
        return host;
    if (host.includes('/'))
        return null;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host))
        return host;
    return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(host) ? host : null;
}
function ipv4(value) {
    const parts = value.split('.');
    if (parts.length !== 4)
        return null;
    let result = 0;
    for (const part of parts) {
        const byte = Number(part);
        if (!Number.isInteger(byte) || byte < 0 || byte > 255)
            return null;
        result = (result * 256) + byte;
    }
    return result;
}
function inCidr(host, rule) {
    const [network, bitsText] = rule.split('/');
    const bits = Number(bitsText);
    const ip = ipv4(host);
    const base = ipv4(network || '');
    if (ip === null || base === null || !Number.isInteger(bits) || bits < 0 || bits > 32)
        return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return ((ip & mask) >>> 0) === ((base & mask) >>> 0);
}
/** True when the declared scope covers this target (exact, subdomain or CIDR). */
function scopeCovers(target, rule) {
    const host = normalizeHost(target);
    const scope = normalizeHost(rule);
    if (!host || !scope)
        return false;
    if (scope.includes('/'))
        return inCidr(host, scope);
    if (scope.startsWith('*.')) {
        const base = scope.slice(2);
        return host === base || host.endsWith(`.${base}`);
    }
    return host === scope;
}
class EngagementScopeStore {
    options;
    store;
    now;
    constructor(options) {
        this.options = options;
        this.now = options.now ?? Date.now;
        this.store = new JsonStore_1.JsonStore(EngagementScopeStore.pathFor(options.directory, options.rootSessionId), () => null);
    }
    static pathFor(directory, rootSessionId) {
        const name = encodeURIComponent(rootSessionId || 'default').replace(/%/g, '_');
        return path.join(directory, `${name}.json`);
    }
    static read(directory, rootSessionId) {
        const store = new JsonStore_1.JsonStore(EngagementScopeStore.pathFor(directory, rootSessionId), () => null);
        const scope = store.loadSync();
        return scope && scope.version === 1 ? scope : null;
    }
    get() {
        const scope = this.store.loadSync();
        return scope && scope.version === 1 ? scope : null;
    }
    set(input) {
        const now = this.now();
        const statement = String(input.statement || '').trim();
        if (statement.length < MIN_STATEMENT || statement.length > MAX_STATEMENT) {
            throw new Error(`必须用一句话说明授权来源与范围（${MIN_STATEMENT}–${MAX_STATEMENT} 字符），例如：已获授权对自有测试环境做安全评估。`);
        }
        const rawTargets = Array.isArray(input.targets) ? input.targets : [];
        if (!rawTargets.length || rawTargets.length > MAX_TARGETS)
            throw new Error(`targets 必须包含 1–${MAX_TARGETS} 个目标。`);
        const targets = [];
        for (const raw of rawTargets) {
            if (typeof raw !== 'string')
                throw new Error('每个目标必须是字符串（主机名、IP、CIDR 或 URL）。');
            if (/^https?:\/\//i.test(raw)) {
                try {
                    const url = new URL(raw);
                    if (url.username || url.password)
                        throw new Error('目标 URL 不能带凭据；把凭据从授权范围中移除。');
                }
                catch (error) {
                    if (error.message.includes('不能带凭据'))
                        throw error;
                }
            }
            const host = normalizeHost(raw);
            if (!host)
                throw new Error(`目标无效：「${String(raw).slice(0, 80)}」。只接受主机名、IPv4、CIDR 或 http(s) URL，且不能带凭据。`);
            if (!targets.includes(host))
                targets.push(host);
        }
        const rawCapabilities = Array.isArray(input.capabilities) ? input.capabilities : ['scan', 'web', 'defense'];
        const capabilities = [];
        for (const raw of rawCapabilities) {
            if (!exports.SECURITY_CAPABILITIES.includes(raw))
                throw new Error(`能力只能是 ${exports.SECURITY_CAPABILITIES.join(' / ')}。`);
            if (!capabilities.includes(raw))
                capabilities.push(raw);
        }
        const maxRequestsPerSecond = Number(input.max_requests_per_second ?? 5);
        if (!Number.isInteger(maxRequestsPerSecond) || maxRequestsPerSecond < 1 || maxRequestsPerSecond > 20) {
            throw new Error('max_requests_per_second 必须是 1–20 的整数。');
        }
        const minutes = Number(input.expires_in_minutes ?? 120);
        if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440)
            throw new Error('expires_in_minutes 必须是 1–1440 的整数。');
        const previous = this.get();
        const scope = {
            version: 1, rootSessionId: this.options.rootSessionId, statement, targets, capabilities,
            maxRequestsPerSecond, expiresAt: now + minutes * 60_000,
            createdAt: previous?.createdAt ?? now, updatedAt: now,
        };
        this.store.saveSync(scope);
        return scope;
    }
    clear() {
        if (!this.get())
            return false;
        this.store.saveSync(null);
        return true;
    }
    /** Throws unless a live scope declares this capability (local defensive scans). */
    authorizeCapability(capability) {
        const scope = this.get();
        if (!scope)
            throw new Error('未声明授权范围：先运行 security_scope action=set，写清授权来源、目标与允许的能力。');
        if (scope.expiresAt <= this.now())
            throw new Error('授权范围已过期；确认任务仍在授权窗口内后重新 security_scope set。');
        if (!scope.capabilities.includes(capability))
            throw new Error(`授权范围未包含 ${capability} 能力；确需时重新声明目标与能力。`);
        return scope;
    }
    /** Throws unless the target and capability are explicitly in the live scope. */
    authorize(target, capability) {
        const scope = this.get();
        if (!scope)
            throw new Error('未声明授权范围：先运行 security_scope action=set，写清授权来源、目标与允许的能力。');
        if (scope.expiresAt <= this.now())
            throw new Error('授权范围已过期；确认任务仍在授权窗口内后重新 security_scope set。');
        if (!scope.capabilities.includes(capability))
            throw new Error(`授权范围未包含 ${capability} 能力；确需时重新声明目标与能力。`);
        if (!scope.targets.some(rule => scopeCovers(target, rule))) {
            throw new Error(`目标不在已声明范围内：${String(target).slice(0, 120)}。先确认授权，再用 security_scope set 添加该目标。`);
        }
        return scope;
    }
    format(scope = this.get()) {
        if (!scope)
            return '(本对话还没有授权范围；先 security_scope action=set。没有范围，扫描/探针/爆破工具都会拒绝执行。)';
        const remaining = Math.max(0, Math.round((scope.expiresAt - this.now()) / 60_000));
        return `# 授权范围\n\n- 授权说明：${scope.statement}\n- 目标：${scope.targets.map(target => `\`${target}\``).join('、')}\n- 能力：${scope.capabilities.join(' / ')}\n- 速率上限：${scope.maxRequestsPerSecond} 请求/秒\n- 剩余：${remaining} 分钟\n\n这是授权声明，不是权限提升；范围外的目标会被工具拒绝。`;
    }
}
exports.EngagementScopeStore = EngagementScopeStore;
//# sourceMappingURL=EngagementScope.js.map
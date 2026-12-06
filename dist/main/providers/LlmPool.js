"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.LlmPool = void 0;
const JsonStore_1 = require("../persistence/JsonStore");
const MAX_MEMBERS = 64;
const MAX_ERROR = 300;
function validate(value) {
    const invalid = () => { throw new Error('LLM 池存档结构异常，原文件已保留。'); };
    if (!value || typeof value !== 'object' || Array.isArray(value))
        return invalid();
    const state = value;
    if (state.version !== 1 || !Array.isArray(state.members) || state.members.length > MAX_MEMBERS)
        return invalid();
    const ids = new Set();
    for (const member of state.members) {
        if (!member || typeof member.profileId !== 'string' || !member.profileId || ids.has(member.profileId))
            return invalid();
        if (!['unknown', 'healthy', 'unhealthy'].includes(member.health))
            return invalid();
        if (!Number.isFinite(member.updatedAt))
            return invalid();
        ids.add(member.profileId);
    }
    return state;
}
class LlmPool {
    file;
    store;
    constructor(file) {
        this.file = file;
        this.store = new JsonStore_1.JsonStore(file, () => null);
    }
    load() {
        const loaded = this.store.loadSync();
        return loaded ? validate(loaded) : { version: 1, members: [] };
    }
    list() { return this.load().members.map(member => ({ ...member })); }
    add(profileId, model) {
        const id = String(profileId || '').trim();
        if (!id)
            throw new Error('profileId 不能为空。');
        const state = this.load();
        const existing = state.members.find(member => member.profileId === id);
        if (existing) {
            existing.model = String(model || existing.model).slice(0, 120);
            existing.updatedAt = Date.now();
            this.store.saveSync(state);
            return { ...existing };
        }
        if (state.members.length >= MAX_MEMBERS)
            throw new Error(`LLM 池成员不能超过 ${MAX_MEMBERS} 个。`);
        const member = { profileId: id, model: String(model || '').slice(0, 120), health: 'unknown', successes: 0, failures: 0, updatedAt: Date.now() };
        state.members.push(member);
        this.store.saveSync(state);
        return { ...member };
    }
    mark(profileId, health, note) {
        const state = this.load();
        const member = state.members.find(item => item.profileId === profileId);
        if (!member)
            throw new Error(`LLM 池里没有 ${profileId}；先用 action=add 添加。`);
        if (!['unknown', 'healthy', 'unhealthy'].includes(health))
            throw new Error('health 只能是 unknown / healthy / unhealthy。');
        member.health = health;
        member.lastCheckedAt = Date.now();
        member.updatedAt = Date.now();
        if (note !== undefined)
            member.lastError = String(note).slice(0, MAX_ERROR) || undefined;
        if (health === 'healthy')
            member.failures = 0;
        this.store.saveSync(state);
        return { ...member };
    }
    /** Record a provider outcome so the pool reflects real availability. */
    record(profileId, success, note) {
        const state = this.load();
        const member = state.members.find(item => item.profileId === profileId);
        if (!member)
            return;
        if (success) {
            member.successes += 1;
            member.health = 'healthy';
            member.lastError = undefined;
        }
        else {
            member.failures += 1;
            member.health = member.failures >= 3 ? 'unhealthy' : member.health;
            member.lastError = String(note || '').slice(0, MAX_ERROR) || undefined;
        }
        member.updatedAt = Date.now();
        this.store.saveSync(state);
    }
    select(preferred) {
        const members = this.load().members;
        if (!members.length)
            return null;
        const preferredMember = preferred ? members.find(member => member.profileId === preferred) : undefined;
        if (preferredMember && preferredMember.health !== 'unhealthy')
            return { ...preferredMember };
        return [...members].sort((a, b) => {
            const rank = (member) => member.health === 'healthy' ? 0 : member.health === 'unknown' ? 1 : 2;
            return rank(a) - rank(b) || a.failures - b.failures || a.updatedAt - b.updatedAt;
        })[0] || null;
    }
    format() {
        const members = this.load().members;
        if (!members.length)
            return '(LLM 池为空；action=add 添加 profile。健康状态来自被动成功/失败计数与显式标记。)';
        return `# LLM 池（${members.length}）\n\n| Profile | 模型 | 健康 | 成功 | 失败 | 最近错误 |\n|---|---|---|---:|---:|---|\n${members.map(member => `| \`${member.profileId}\` | ${member.model || '—'} | ${member.health} | ${member.successes} | ${member.failures} | ${(member.lastError || '—').replace(/\|/g, '\\|').slice(0, 120)} |`).join('\n')}\n\n选择时优先 healthy、失败最少；unhealthy 不会静默替换模型。`;
    }
}
exports.LlmPool = LlmPool;
//# sourceMappingURL=LlmPool.js.map
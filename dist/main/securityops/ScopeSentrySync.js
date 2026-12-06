"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.ScopeSentrySync = void 0;
exports.scopeSentryConfig = scopeSentryConfig;
function scopeSentryConfig(env = process.env) {
    const raw = String(env.IEXA_SCOPESENTRY_URL || '').trim();
    const token = String(env.IEXA_SCOPESENTRY_TOKEN || '').trim();
    if (!raw || !token)
        return null;
    let url;
    try {
        url = new URL(raw);
    }
    catch {
        return null;
    }
    const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))
        return null;
    if (url.username || url.password || token.length < 16)
        return null;
    return { baseUrl: url.toString().replace(/\/$/, ''), token };
}
function validCompanies(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value))
        return [];
    const companies = value.companies;
    if (!Array.isArray(companies) || companies.length > 64)
        return [];
    const result = [];
    for (const raw of companies) {
        if (!raw || typeof raw !== 'object' || Array.isArray(raw))
            continue;
        const item = raw;
        const company = String(item.company || item.name || '').trim().slice(0, 120);
        if (!company)
            continue;
        const assets = [];
        if (Array.isArray(item.assets)) {
            for (const asset of item.assets.slice(0, 1_000)) {
                if (!asset || typeof asset !== 'object' || Array.isArray(asset))
                    continue;
                const entry = asset;
                const name = String(entry.value || entry.host || entry.url || '').trim().slice(0, 500);
                if (name)
                    assets.push({ value: name, type: String(entry.type || 'host').slice(0, 40) });
            }
        }
        result.push({ company, assets });
    }
    return result;
}
class ScopeSentrySync {
    graph;
    constructor(graph) {
        this.graph = graph;
    }
    configured() { return scopeSentryConfig() !== null; }
    async pull(config = scopeSentryConfig()) {
        if (!config)
            return { output: '未配置 ScopeSentry：设置 IEXA_SCOPESENTRY_URL 与 IEXA_SCOPESENTRY_TOKEN（至少 16 字符）后再同步。', success: false };
        try {
            const response = await fetch(`${config.baseUrl}/api/scopes`, {
                method: 'GET', headers: { authorization: `Bearer ${config.token}`, accept: 'application/json' },
                signal: AbortSignal.timeout(10_000), redirect: 'error',
            });
            if (!response.ok)
                return { output: `ScopeSentry 拉取失败：HTTP ${response.status}（未记录 token）。`, success: false };
            const body = await response.json();
            const companies = validCompanies(body);
            if (!companies.length)
                return { output: 'ScopeSentry 返回的 scope 为空或格式不符（期望 { companies: [{ company, assets: [{ value, type }] }] }）。', success: false };
            let assets = 0;
            for (const company of companies) {
                this.graph.setCompany(company.company);
                for (const asset of company.assets) {
                    this.graph.addAsset(asset.value, asset.type, company.company);
                    assets++;
                }
            }
            return { output: `ScopeSentry 同步完成：公司 ${companies.length} 个，资产 ${assets} 个。\n\n${this.graph.format()}`, success: true };
        }
        catch (error) {
            return { output: `ScopeSentry 拉取失败：${error.message.replace(/Bearer\s+\S+/gi, 'Bearer [redacted]')}`, success: false };
        }
    }
    async push(findings, config = scopeSentryConfig()) {
        if (!config)
            return { output: '未配置 ScopeSentry：设置 IEXA_SCOPESENTRY_URL 与 IEXA_SCOPESENTRY_TOKEN（至少 16 字符）后再同步。', success: false };
        if (!findings.length)
            return { output: '没有可同步的漏洞发现。', success: false };
        try {
            // PoC, evidence text and credentials are deliberately not pushed; the
            // remote service receives only the reviewable finding identity.
            const payload = findings.slice(0, 500).map(finding => ({ severity: finding.severity, category: finding.category, title: finding.title.slice(0, 200), target: finding.target.slice(0, 500), status: finding.status || 'open' }));
            const response = await fetch(`${config.baseUrl}/api/findings`, {
                method: 'POST', headers: { authorization: `Bearer ${config.token}`, 'content-type': 'application/json', accept: 'application/json' },
                body: JSON.stringify({ findings: payload }), signal: AbortSignal.timeout(10_000), redirect: 'error',
            });
            if (!response.ok)
                return { output: `ScopeSentry 推送失败：HTTP ${response.status}（未记录 token）。`, success: false };
            return { output: `ScopeSentry 推送完成：${payload.length} 个发现（仅标识字段；PoC/证据/凭据不发送）。`, success: true };
        }
        catch (error) {
            return { output: `ScopeSentry 推送失败：${error.message.replace(/Bearer\s+\S+/gi, 'Bearer [redacted]')}`, success: false };
        }
    }
}
exports.ScopeSentrySync = ScopeSentrySync;
//# sourceMappingURL=ScopeSentrySync.js.map
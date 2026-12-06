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
exports.SecurityWorkspace = void 0;
// =============================================================================
// Security workspace
//
// Native assembly of the ARTEX security surfaces: company scope, exploration /
// asset graph, coverage, findings with PoC and retest lifecycle, pentest report,
// traffic recording, local interception proxy, ScopeSentry sync, LLM pool,
// blackboard, approvals and the optional PostgreSQL usage backend.
//
// It owns only state; security gates (authorized scope, explicit acknowledgement,
// bounded attempts and redaction) live in the individual modules and are not
// relaxed here.
// =============================================================================
const path = __importStar(require("path"));
const EngagementScope_1 = require("./EngagementScope");
const SecurityGraphStore_1 = require("../context/SecurityGraphStore");
const BlackboardStore_1 = require("../context/BlackboardStore");
const TrafficStore_1 = require("./TrafficStore");
const PentestReport_1 = require("./PentestReport");
const ScopeSentrySync_1 = require("./ScopeSentrySync");
const InterceptProxy_1 = require("./InterceptProxy");
const LlmPool_1 = require("../providers/LlmPool");
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const STATUSES = ['open', 'retesting', 'fixed', 'accepted', 'false_positive'];
const RELATIONS = ['owns', 'contains', 'tests', 'found', 'depends', 'notes'];
const MAX_POC = 8_000;
const MAX_EVIDENCE = 2_000;
const digest = (value) => require('crypto').createHash('sha256').update(value).digest('hex').slice(0, 16);
function formatFindings(findings) {
    if (!findings.length)
        return '(本对话还没有漏洞发现；用 finding action=create 记录。)';
    return `# 漏洞发现（${findings.length} 个生命周期）\n\n| id | 严重等级 | 类别 | 目标 | 状态 | 复测 | 标题 |\n|---|---|---|---|---|---|---|\n${findings.map(finding => `| \`${String(finding.findingId || finding.id || '').slice(0, 40)}\` | ${finding.severity} | ${finding.category} | \`${String(finding.target || '').replace(/\|/g, '\\|').slice(0, 120)}\` | ${finding.status || 'open'} | ${finding.retest ? finding.retest.status : '—'} | ${String(finding.title || '').replace(/\|/g, '\\|').slice(0, 120)} |`).join('\n')}\n\n用 finding_retest 记录修复复测；PoC 只保存在安全发现链中，不写入审计证据参数。`;
}
class SecurityWorkspace {
    options;
    scopes;
    graphStore;
    blackboard;
    traffic;
    proxy;
    sync;
    pool;
    usage;
    reports;
    constructor(options) {
        this.options = options;
        const security = options.directory;
        this.scopes = new EngagementScope_1.EngagementScopeStore({ directory: path.join(security, 'scopes'), rootSessionId: options.rootSessionId });
        this.graphStore = new SecurityGraphStore_1.SecurityGraphStore(options.rootSessionId, path.join(security, 'graph'));
        this.blackboard = new BlackboardStore_1.BlackboardStore(options.rootSessionId, path.join(security, 'blackboard'));
        this.traffic = new TrafficStore_1.TrafficStore(options.rootSessionId, path.join(security, 'traffic'));
        this.proxy = new InterceptProxy_1.InterceptProxy(this.scopes, this.traffic, options.rootSessionId);
        this.sync = new ScopeSentrySync_1.ScopeSentrySync(this.graphStore);
        this.pool = new LlmPool_1.LlmPool(path.join(security, 'llm-pool.json'));
        this.usage = options.usageStore;
        this.reports = path.join(security, 'reports');
    }
    /** Company scope + authorized engagement scope, root-only for mutation. */
    companyScope(args, sessionId) {
        const action = String(args.action || 'show');
        const isRoot = sessionId === this.options.rootSessionId;
        try {
            if (action === 'set') {
                if (!isRoot)
                    return { output: '只有主代理可以设置公司 scope。', success: false };
                const company = String(args.company || '').trim().slice(0, 120);
                if (!company)
                    return { output: 'company_scope action=set 需要 company。', success: false };
                const scope = args.statement === undefined && args.targets === undefined ? this.scopes.get() : this.scopes.set(args);
                this.graphStore.setCompany(company);
                return { output: `公司 scope 已设为 ${company}。\n\n${this.graphStore.format()}\n\n${this.scopes.format(scope)}`, success: true };
            }
            if (action === 'clear') {
                if (!isRoot)
                    return { output: '只有主代理可以清除授权范围。', success: false };
                return { output: this.scopes.clear() ? '授权范围已清除。' : '(本对话没有授权范围)', success: true };
            }
            return { output: `${this.scopes.format()}\n\n${this.graphStore.format()}`, success: true };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    assetGraph(args, sessionId) {
        const action = String(args.action || 'list');
        try {
            if (action === 'add') {
                const value = String(args.value || '').trim();
                if (!value)
                    return { output: 'asset_graph action=add 需要 value（主机/URL/仓库）。', success: false };
                this.graphStore.addAsset(value, String(args.kind || 'host'), args.company === undefined ? undefined : String(args.company));
                return { output: `资产已加入。\n\n${this.graphStore.format()}`, success: true };
            }
            if (action === 'link') {
                const from = String(args.from || '').trim();
                const to = String(args.to || '').trim();
                const relation = String(args.relation || 'contains');
                if (!from || !to)
                    return { output: 'asset_graph action=link 需要 from 与 to。', success: false };
                if (!RELATIONS.includes(relation))
                    return { output: `relation 只能是 ${RELATIONS.join(' / ')}。`, success: false };
                this.graphStore.link(from, relation, to);
                return { output: `关系已记录：${from} —${relation}→ ${to}\n\n${this.graphStore.format()}`, success: true };
            }
            if (action === 'task') {
                const title = String(args.title || '').trim();
                if (!title)
                    return { output: 'asset_graph action=task 需要 title。', success: false };
                const task = this.graphStore.addTask(title, String(args.status || 'pending'));
                return { output: `任务节点已加入：${task.label}（${task.status}）`, success: true };
            }
            if (action === 'coverage')
                return { output: this.coverage(args).output, success: true };
            if (action === 'list')
                return { output: this.graphStore.format(), success: true };
            return { output: 'action 只能是 add / link / task / coverage / list。', success: false };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    coverage(args = {}) {
        const coverage = this.graphStore.coverage(args.company === undefined ? undefined : String(args.company));
        const rows = coverage.byCompany.map(group => `| ${group.company || '(未归属)'} | ${group.assets} | ${group.tested} | ${group.percent}% |`).join('\n');
        return {
            output: `# 覆盖情况\n\n- 公司：${coverage.company || '全部'}\n- 资产：${coverage.assets}\n- 已测试：${coverage.tested}（${coverage.percent}%）\n- 有发现：${coverage.withFindings}\n\n| 公司 | 资产 | 已覆盖 | 覆盖率 |\n|---|---:|---:|---:|\n${rows || '| — | 0 | 0 | 0% |'}\n\n覆盖来自资产图上的 tests/found 关系；先用 asset_graph 建图、finding 记录发现。`,
            coverage, success: true,
        };
    }
    blackboardTool(args, sessionId) {
        const action = String(args.action || 'list');
        try {
            if (action === 'set') {
                const entry = this.blackboard.set(sessionId, args.content, String(args.kind || 'note'));
                return { output: `已写入黑板（${entry.kind}，作者 ${entry.author.slice(0, 8)}）。\n\n${this.blackboard.format()}`, success: true };
            }
            if (action === 'clear') {
                if (sessionId !== this.options.rootSessionId)
                    return { output: '只有主代理可以清空黑板。', success: false };
                const removed = this.blackboard.clear();
                return { output: `黑板已清空（${removed} 条）。`, success: true };
            }
            return { output: this.blackboard.format(), success: true };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    async findingsTool(args, sessionId) {
        const action = String(args.action || 'list');
        const root = this.options.rootSessionId;
        try {
            if (action === 'create') {
                const severity = String(args.severity || 'info');
                if (!SEVERITIES.includes(severity))
                    return { output: `severity 只能是 ${SEVERITIES.join(' / ')}。`, success: false };
                const title = String(args.title || '').trim();
                const target = String(args.target || '').trim();
                if (!title || title.length > 200)
                    return { output: 'finding action=create 需要 1–200 字符的 title。', success: false };
                if (!target || target.length > 500)
                    return { output: 'finding action=create 需要 target（资产/URL）。', success: false };
                const poc = args.poc === undefined ? '' : String(args.poc);
                if (poc.length > MAX_POC)
                    return { output: `PoC 不能超过 ${MAX_POC} 字符；大文件落盘后写路径。`, success: false };
                const status = (args.status === undefined ? 'open' : String(args.status));
                if (!STATUSES.includes(status))
                    return { output: `status 只能是 ${STATUSES.join(' / ')}。`, success: false };
                const evidence = String(args.evidence || '').slice(0, MAX_EVIDENCE);
                const findingId = `finding_${digest(`${severity}|${target}|${title}`)}`;
                await this.options.findings.append({ sessionId, rootSessionId: root, severity, category: String(args.category || 'web').slice(0, 80),
                    title, target, evidence: evidence || '未提供额外证据（见 PoC）', ...(poc ? { poc } : {}), status, findingId, source: 'finding' });
                this.graphStore.addAsset(target, String(args.asset_kind || 'host'));
                this.graphStore.addFinding(target, title, severity);
                return { output: `漏洞发现已记录：\`${findingId}\`（${severity}）。\n\n${formatFindings(await this.options.findings.lifecycle(root))}`, success: true };
            }
            if (action === 'update') {
                const findingId = String(args.finding_id || '').trim();
                if (!findingId)
                    return { output: 'finding action=update 需要 finding_id（见 finding action=list）。', success: false };
                const current = await this.options.findings.getFinding(root, findingId);
                if (!current)
                    return { output: `没有 finding ${findingId}。`, success: false };
                const status = (args.status === undefined ? current.status || 'open' : String(args.status));
                if (!STATUSES.includes(status))
                    return { output: `status 只能是 ${STATUSES.join(' / ')}。`, success: false };
                const note = String(args.note || '').slice(0, MAX_EVIDENCE);
                await this.options.findings.append({ sessionId, rootSessionId: root, severity: current.severity, category: current.category,
                    title: current.title, target: current.target, evidence: note || current.evidence, ...(current.poc ? { poc: current.poc } : {}),
                    status, findingId, retest: current.retest, source: 'finding' });
                return { output: `finding \`${findingId}\` 已更新为 ${status}。\n\n${formatFindings(await this.options.findings.lifecycle(root))}`, success: true };
            }
            if (action === 'retest') {
                const findingId = String(args.finding_id || '').trim();
                const result = String(args.result || '');
                if (!findingId)
                    return { output: 'finding action=retest 需要 finding_id。', success: false };
                if (!['passed', 'failed', 'inconclusive'].includes(result))
                    return { output: 'result 只能是 passed / failed / inconclusive。', success: false };
                const current = await this.options.findings.getFinding(root, findingId);
                if (!current)
                    return { output: `没有 finding ${findingId}。`, success: false };
                const status = result === 'passed' ? 'fixed' : result === 'failed' ? 'open' : 'retesting';
                const evidence = String(args.evidence || '').slice(0, MAX_EVIDENCE);
                await this.options.findings.append({ sessionId, rootSessionId: root, severity: current.severity, category: current.category,
                    title: current.title, target: current.target, evidence: current.evidence, ...(current.poc ? { poc: current.poc } : {}),
                    status, findingId, retest: { status: result, evidence: evidence || '复测已记录', ts: Date.now() }, source: 'finding' });
                return { output: `复测已记录：\`${findingId}\` → ${result}（发现状态 ${status}）。\n\n${formatFindings(await this.options.findings.lifecycle(root))}`, success: true };
            }
            return { output: formatFindings(await this.options.findings.lifecycle(root)), success: true };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    async pentestReport(sessionId) {
        try {
            const root = this.options.rootSessionId;
            const scope = this.scopes.get();
            const graph = this.graphStore.get();
            const coverage = this.graphStore.coverage();
            const findings = await this.options.findings.lifecycle(root);
            const records = await this.options.evidence.readAll(root);
            let evidenceVerified = false;
            try {
                evidenceVerified = this.collectVerification(records);
            }
            catch {
                evidenceVerified = false;
            }
            const findingsVerified = (await this.options.findings.verifyAll(root)).ok;
            const input = {
                sessionId, company: graph.company || '', scopeStatement: scope?.statement,
                scopeTargets: scope?.targets, graph,
                coverage, findings, evidence: records, plan: this.options.taskPlan?.(),
                evidenceVerified, findingsVerified, generatedAt: new Date(),
            };
            const report = await (0, PentestReport_1.writePentestReport)(this.reports, sessionId, input);
            return { output: `渗透测试报告已生成：${report.path}\n公司：${graph.company || '未设置'}；资产：${coverage.assets}；覆盖：${coverage.tested}/${coverage.assets}（${coverage.percent}%）；发现：${findings.length}；证据：${records.length} 条。证据链${evidenceVerified ? '通过' : '未通过'}；发现链${findingsVerified ? '通过' : '未通过'}。`, success: evidenceVerified && findingsVerified, path: report.path, size: report.size };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    /** Verify evidence chains through the same store instance semantics. */
    collectVerification(records) {
        const chains = new Map();
        for (const record of records)
            chains.set(record.sessionId, [...(chains.get(record.sessionId) || []), record]);
        for (const chain of chains.values()) {
            let previous = '';
            for (const record of chain) {
                const { hash, ...base } = record;
                const expected = require('crypto').createHash('sha256').update(JSON.stringify(base)).digest('hex');
                if (record.previousHash !== previous || hash !== expected)
                    return false;
                previous = hash;
            }
        }
        return records.length > 0;
    }
    trafficTool(args) {
        const action = String(args.action || 'list');
        const id = String(args.id || '').trim();
        try {
            if (action === 'get') {
                if (!id)
                    return { output: 'traffic action=get 需要 id（见 action=list）。', success: false };
                const record = this.traffic.get(id);
                if (!record)
                    return { output: `没有流量记录 ${id}。`, success: false };
                return { output: `# 流量 ${record.id}\n\n- 时间：${new Date(record.ts).toISOString()}\n- 来源：${record.source}\n- ${record.method} ${record.url}\n- 状态：${record.status}\n- 请求头：\n\`\`\`\n${Object.entries(record.requestHeaders).map(([name, value]) => `${name}: ${value}`).join('\n')}\n\`\`\`\n- 响应头：\n\`\`\`\n${Object.entries(record.responseHeaders).map(([name, value]) => `${name}: ${value}`).join('\n')}\n\`\`\`\n- 请求正文前缀：\n\`\`\`\n${record.requestBody}\n\`\`\`\n- 响应正文前缀：\n\`\`\`\n${record.responseBody}\n\`\`\`\n\n凭据类头部已脱敏。`, success: true };
            }
            return { output: this.traffic.format(Number(args.limit) || 20), success: true };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    async proxyTool(args, sessionId) {
        const action = String(args.action || 'status');
        try {
            if (action === 'start') {
                if (sessionId !== this.options.rootSessionId)
                    return { output: '只有主代理可以启动拦截代理。', success: false };
                if (!this.scopes.get())
                    return { output: '未声明授权范围：先 security_scope set 再启动代理。', success: false };
                const started = await this.proxy.start();
                return { output: `本地拦截代理已启动：${started.address}\n把测试客户端的 HTTP/HTTPS 代理显式指向该地址；只转发已授权目标，CONNECT 仅隧道不伪造证书。`, success: true };
            }
            if (action === 'stop') {
                if (sessionId !== this.options.rootSessionId)
                    return { output: '只有主代理可以停止拦截代理。', success: false };
                await this.proxy.stop();
                return { output: '本地拦截代理已停止。', success: true };
            }
            const status = this.proxy.status();
            return { output: status.running ? `拦截代理运行中：${status.address}` : '拦截代理未运行；用 proxy action=start。', success: true };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    async scopeSentry(args) {
        const action = String(args.action || 'pull');
        try {
            if (action === 'pull')
                return await this.sync.pull();
            if (action === 'push')
                return await this.sync.push(await this.options.findings.lifecycle(this.options.rootSessionId));
            return { output: 'action 只能是 pull / push。', success: false };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    llmPool(args) {
        const action = String(args.action || 'list');
        try {
            if (action === 'add') {
                const member = this.pool.add(String(args.profile_id || ''), String(args.model || ''));
                return { output: `已加入 LLM 池：${member.profileId}（${member.model || '—'}）\n\n${this.pool.format()}`, success: true };
            }
            if (action === 'mark') {
                const member = this.pool.mark(String(args.profile_id || ''), String(args.health || 'unknown'), args.note === undefined ? undefined : String(args.note));
                return { output: `已标记 ${member.profileId}：${member.health}\n\n${this.pool.format()}`, success: true };
            }
            return { output: this.pool.format(), success: true };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    async usageDb(args) {
        const action = String(args.action || 'status');
        try {
            if (!this.usage || !this.usage.configured())
                return { output: `PostgreSQL 用量后端未启用（${this.usage ? '未设置 IEXA_DATABASE_URL' : '服务端未装配'}）。本地 token 账本仍是权威。`, success: true };
            if (action === 'summary') {
                const rows = await this.usage.summary({ since: args.since === undefined ? undefined : Number(args.since), limit: Number(args.limit) || 100 });
                return { output: rows.length ? `# PostgreSQL 用量汇总\n\n| Profile | Provider | Model | Input | Output | 请求 |\n|---|---|---|---:|---:|---:|\n${rows.map(row => `| \`${row.profileId}\` | ${row.provider} | ${row.model} | ${row.inputTokens} | ${row.outputTokens} | ${row.requests} |`).join('\n')}` : '(没有匹配的用量记录)', success: true };
            }
            return { output: 'PostgreSQL 用量后端已启用；action=summary 查看聚合。', success: true };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    health() {
        const graph = this.graphStore.get();
        const findings = graph.nodes.filter(node => node.kind === 'finding').length;
        return {
            status: 'ok', rootSessionId: this.options.rootSessionId, company: graph.company || '',
            assets: graph.nodes.filter(node => node.kind === 'asset').length, findings,
            traffic: this.traffic.list(100).length,
            proxy: this.proxy.status(), scope: !!this.scopes.get(),
            usageBackend: this.usage?.configured() ? 'postgres' : 'local',
            pool: this.pool.list().map(member => ({ profileId: member.profileId, health: member.health, failures: member.failures })),
            uptimeSeconds: Math.round(process.uptime()),
        };
    }
    async overview(sessionId) {
        const graph = this.graphStore.get();
        const findings = await this.options.findings.lifecycle(this.options.rootSessionId);
        const records = await this.options.evidence.readAll(this.options.rootSessionId);
        return {
            company: graph.company || '', scope: this.scopes.get(), graph, coverage: this.graphStore.coverage(),
            findings, traffic: this.traffic.list(50), evidence: records.length, events: records.slice(-50), plan: this.options.taskPlan?.() || null,
            health: this.health(), pool: this.pool.list(), approvals: this.options.approvals?.() || [],
        };
    }
    async close() { await this.proxy.stop(); await this.usage?.close(); }
}
exports.SecurityWorkspace = SecurityWorkspace;
//# sourceMappingURL=SecurityWorkspace.js.map
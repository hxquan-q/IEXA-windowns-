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
exports.SecurityGraphStore = void 0;
exports.computeCoverage = computeCoverage;
// =============================================================================
// Security exploration / asset graph
//
// A small, durable graph per root session: company scope → assets → services,
// findings and tasks. It is the native counterpart of ARTEX's exploration and
// asset graphs, reused by coverage, the pentest report and ScopeSentry sync.
// Node ids are deterministic so repeated discovery merges instead of duplicating.
// =============================================================================
const path = __importStar(require("path"));
const crypto_1 = require("crypto");
const JsonStore_1 = require("../persistence/JsonStore");
const KIND_ORDER = ['company', 'asset', 'finding', 'task', 'note'];
const MAX_NODES = 2_000;
const MAX_EDGES = 4_000;
const MAX_LABEL = 300;
const copy = (value) => JSON.parse(JSON.stringify(value));
const digest = (value) => (0, crypto_1.createHash)('sha256').update(value).digest('hex').slice(0, 16);
const normalize = (value, max = MAX_LABEL) => String(value || '').trim().replace(/\s+/g, ' ').slice(0, max);
const nodeId = (kind, label) => `${kind}:${digest(label.toLowerCase())}`;
function validate(graph, root) {
    const invalid = (reason) => { throw new Error(`安全图存档结构异常（${reason}），原文件已保留。`); };
    if (!graph || typeof graph !== 'object' || Array.isArray(graph))
        return invalid('根节点');
    if (graph.version !== 1 || graph.rootSessionId !== root)
        return invalid('版本或会话');
    if (!Number.isFinite(graph.updatedAt))
        return invalid('时间');
    if (graph.company !== undefined && (typeof graph.company !== 'string' || graph.company.length > 120))
        return invalid('公司');
    if (!Array.isArray(graph.nodes) || graph.nodes.length > MAX_NODES)
        return invalid('节点数量');
    if (!Array.isArray(graph.edges) || graph.edges.length > MAX_EDGES)
        return invalid('边数量');
    const ids = new Set();
    for (const node of graph.nodes) {
        if (!node || typeof node.id !== 'string' || !node.id || ids.has(node.id))
            return invalid('节点 id');
        if (!KIND_ORDER.includes(node.kind))
            return invalid('节点类型');
        if (typeof node.label !== 'string' || !node.label || node.label.length > MAX_LABEL)
            return invalid('节点标签');
        if (node.value !== undefined && typeof node.value !== 'string')
            return invalid('节点值');
        ids.add(node.id);
    }
    for (const edge of graph.edges) {
        if (!edge || !ids.has(edge.from) || !ids.has(edge.to))
            return invalid('边引用');
        if (!['owns', 'contains', 'tests', 'found', 'depends', 'notes'].includes(edge.relation))
            return invalid('关系');
    }
    return graph;
}
/** Assets with a finding or a test edge are considered tested for coverage. */
function computeCoverage(graph, company) {
    if (!graph)
        return { company: company || '', assets: 0, withFindings: 0, tested: 0, percent: 0, byCompany: [] };
    const byId = new Map(graph.nodes.map(node => [node.id, node]));
    const assetNodes = graph.nodes.filter(node => node.kind === 'asset');
    const tested = new Set();
    const found = new Set();
    for (const edge of graph.edges) {
        if (!byId.get(edge.to) || byId.get(edge.to).kind !== 'asset')
            continue;
        if (edge.relation === 'found') {
            tested.add(edge.to);
            found.add(edge.to);
        }
        if (edge.relation === 'tests')
            tested.add(edge.to);
    }
    const groups = new Map();
    for (const asset of assetNodes) {
        // value holds the owning company scope; status holds the asset type.
        const key = asset.value || '';
        const group = groups.get(key) || { assets: 0, tested: 0 };
        group.assets++;
        if (tested.has(asset.id))
            group.tested++;
        groups.set(key, group);
    }
    const assets = company ? groups.get(company)?.assets ?? 0 : assetNodes.length;
    const testedCount = company ? groups.get(company)?.tested ?? 0 : tested.size;
    const withFindings = company ? assetNodes.filter(asset => found.has(asset.id) && asset.value === company).length : found.size;
    const percent = assets ? Math.round((testedCount / assets) * 100) : 0;
    return {
        company: company || graph.company || '',
        assets, withFindings, tested: testedCount, percent,
        byCompany: [...groups.entries()].map(([name, group]) => ({
            company: name, assets: group.assets, tested: group.tested,
            percent: group.assets ? Math.round((group.tested / group.assets) * 100) : 0,
        })),
    };
}
class SecurityGraphStore {
    root;
    directory;
    graph;
    store;
    constructor(root, directory) {
        this.root = root;
        this.directory = directory;
        this.store = new JsonStore_1.JsonStore(SecurityGraphStore.pathFor(directory, root), () => null);
        const loaded = this.store.loadSync();
        this.graph = loaded ? validate(copy(loaded), root) : {
            version: 1, rootSessionId: root, updatedAt: Date.now(), nodes: [], edges: [],
        };
    }
    static pathFor(directory, rootSessionId) {
        return path.join(directory, `${digest(rootSessionId)}.json`);
    }
    static read(directory, rootSessionId) {
        const store = new JsonStore_1.JsonStore(SecurityGraphStore.pathFor(directory, rootSessionId), () => null);
        const loaded = store.loadSync();
        return loaded ? validate(copy(loaded), rootSessionId) : null;
    }
    get() { return copy(this.graph); }
    save() { this.graph.updatedAt = Date.now(); this.store.saveSync(this.graph); }
    upsert(kind, label, value, status) {
        const id = nodeId(kind, label);
        const now = Date.now();
        const existing = this.graph.nodes.find(node => node.id === id);
        if (existing) {
            existing.label = label.slice(0, MAX_LABEL);
            if (value !== undefined)
                existing.value = value;
            if (status !== undefined)
                existing.status = status;
            existing.updatedAt = now;
            return existing;
        }
        if (this.graph.nodes.length >= MAX_NODES)
            throw new Error(`安全图节点不能超过 ${MAX_NODES} 个。`);
        const node = { id, kind, label: label.slice(0, MAX_LABEL), ...(value !== undefined ? { value } : {}), ...(status !== undefined ? { status } : {}), createdAt: now, updatedAt: now };
        this.graph.nodes.push(node);
        return node;
    }
    edge(from, relation, to) {
        if (relation === 'owns' || relation === 'contains') {
            if (from.id === to.id)
                throw new Error('节点不能与自己建立关系。');
            if (relation === 'owns' && from.kind !== 'company')
                throw new Error('owns 只能从 company 指向资产。');
            if (relation === 'contains' && from.kind !== 'company' && from.kind !== 'asset')
                throw new Error('contains 只能从 company/asset 发出。');
        }
        if (this.graph.edges.some(edge => edge.from === from.id && edge.relation === relation && edge.to === to.id))
            return;
        if (this.graph.edges.length >= MAX_EDGES)
            throw new Error(`安全图关系不能超过 ${MAX_EDGES} 条。`);
        this.graph.edges.push({ from: from.id, relation, to: to.id, createdAt: Date.now() });
    }
    setCompany(name) {
        const company = normalize(name, 120);
        if (!company)
            throw new Error('公司名称不能为空。');
        this.upsert('company', company);
        this.graph.company = company;
        this.save();
        return this.get();
    }
    addAsset(value, type = 'host', company) {
        const label = normalize(value, 500);
        if (!label)
            throw new Error('资产值不能为空。');
        const scope = normalize(company || this.graph.company, 120);
        const asset = this.upsert('asset', label, scope || undefined, type);
        if (scope) {
            const companyNode = this.upsert('company', scope);
            this.edge(companyNode, 'owns', asset);
        }
        this.save();
        return copy(asset);
    }
    addFinding(target, title, severity) {
        const label = normalize(title, 200) || 'finding';
        const finding = this.upsert('finding', `${label} @ ${normalize(target, 300)}`, undefined, severity);
        const asset = this.graph.nodes.find(node => node.kind === 'asset' && node.label === normalize(target, 500));
        if (asset)
            this.edge(finding, 'found', asset);
        this.save();
        return copy(finding);
    }
    addTask(title, status = 'pending') {
        const task = this.upsert('task', normalize(title, 200), undefined, status);
        this.save();
        return copy(task);
    }
    updateTaskStatus(title, status) {
        const task = this.graph.nodes.find(node => node.kind === 'task' && node.label === normalize(title, 200));
        if (task) {
            task.status = status;
            this.save();
        }
    }
    addNote(content) {
        const note = this.upsert('note', normalize(content, 500), undefined);
        this.save();
        return copy(note);
    }
    link(from, relation, to) {
        const find = (label) => {
            const node = this.graph.nodes.find(item => item.label === normalize(label, 500) || item.id === label);
            if (!node)
                throw new Error(`安全图中没有节点「${String(label).slice(0, 120)}」；先添加资产/公司/发现。`);
            return node;
        };
        this.edge(find(from), relation, find(to));
        this.save();
    }
    list() { return this.get(); }
    coverage(company) { return computeCoverage(this.graph, company); }
    format() {
        const graph = this.graph;
        const coverage = computeCoverage(graph);
        const byKind = KIND_ORDER.map(kind => `${kind} ${graph.nodes.filter(node => node.kind === kind).length}`).join(' · ');
        const nodes = graph.nodes.slice(0, 200).map(node => `| \`${node.id.slice(0, 24)}\` | ${node.kind} | ${node.label.replace(/\|/g, '\\|')} | ${node.value || '—'} | ${node.status || '—'} |`).join('\n');
        const edges = graph.edges.slice(0, 200).map(edge => {
            const from = graph.nodes.find(node => node.id === edge.from);
            const to = graph.nodes.find(node => node.id === edge.to);
            return `- ${from?.label || edge.from} —${edge.relation}→ ${to?.label || edge.to}`;
        }).join('\n');
        return `# 安全探索图\n\n- 公司 scope：${graph.company || '未设置（用 company_scope set）'}\n- 节点：${byKind}\n- 资产覆盖率：${coverage.tested}/${coverage.assets}（${coverage.percent}%），有发现：${coverage.withFindings}\n\n| 节点 | 类型 | 标签 | 公司/类型 | 状态 |\n|---|---|---|---|---|\n${nodes || '| — | — | — | — | — |'}\n\n${edges ? `## 关系\n\n${edges}\n` : ''}${coverage.byCompany.length ? `\n## 覆盖率\n\n${coverage.byCompany.map(group => `- ${group.company || '(未归属)'}：${group.tested}/${group.assets}（${group.percent}%）`).join('\n')}\n` : ''}`;
    }
}
exports.SecurityGraphStore = SecurityGraphStore;
//# sourceMappingURL=SecurityGraphStore.js.map
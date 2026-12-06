// =============================================================================
// Security exploration / asset graph
//
// A small, durable graph per root session: company scope → assets → services,
// findings and tasks. It is the native counterpart of ARTEX's exploration and
// asset graphs, reused by coverage, the pentest report and ScopeSentry sync.
// Node ids are deterministic so repeated discovery merges instead of duplicating.
// =============================================================================
import * as path from 'path';
import { createHash } from 'crypto';
import { JsonStore } from '../persistence/JsonStore';

export type GraphNodeKind = 'company' | 'asset' | 'finding' | 'task' | 'note';
export type GraphRelation = 'owns' | 'contains' | 'tests' | 'found' | 'depends' | 'notes';

export interface GraphNode {
  id: string;
  kind: GraphNodeKind;
  label: string;
  value?: string;
  status?: string;
  createdAt: number;
  updatedAt: number;
}

export interface GraphEdge {
  from: string;
  relation: GraphRelation;
  to: string;
  createdAt: number;
}

export interface SecurityGraph {
  version: 1;
  rootSessionId: string;
  company?: string;
  updatedAt: number;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface CoverageReport {
  company: string;
  assets: number;
  withFindings: number;
  tested: number;
  percent: number;
  byCompany: Array<{ company: string; assets: number; tested: number; percent: number }>;
}

const KIND_ORDER: GraphNodeKind[] = ['company', 'asset', 'finding', 'task', 'note'];
const MAX_NODES = 2_000;
const MAX_EDGES = 4_000;
const MAX_LABEL = 300;

const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value));
const digest = (value: string) => createHash('sha256').update(value).digest('hex').slice(0, 16);
const normalize = (value: unknown, max = MAX_LABEL): string => String(value || '').trim().replace(/\s+/g, ' ').slice(0, max);
const nodeId = (kind: GraphNodeKind, label: string): string => `${kind}:${digest(label.toLowerCase())}`;

function validate(graph: SecurityGraph, root: string): SecurityGraph {
  const invalid = (reason: string): never => { throw new Error(`安全图存档结构异常（${reason}），原文件已保留。`); };
  if (!graph || typeof graph !== 'object' || Array.isArray(graph)) return invalid('根节点');
  if (graph.version !== 1 || graph.rootSessionId !== root) return invalid('版本或会话');
  if (!Number.isFinite(graph.updatedAt)) return invalid('时间');
  if (graph.company !== undefined && (typeof graph.company !== 'string' || graph.company.length > 120)) return invalid('公司');
  if (!Array.isArray(graph.nodes) || graph.nodes.length > MAX_NODES) return invalid('节点数量');
  if (!Array.isArray(graph.edges) || graph.edges.length > MAX_EDGES) return invalid('边数量');
  const ids = new Set<string>();
  for (const node of graph.nodes) {
    if (!node || typeof node.id !== 'string' || !node.id || ids.has(node.id)) return invalid('节点 id');
    if (!KIND_ORDER.includes(node.kind)) return invalid('节点类型');
    if (typeof node.label !== 'string' || !node.label || node.label.length > MAX_LABEL) return invalid('节点标签');
    if (node.value !== undefined && typeof node.value !== 'string') return invalid('节点值');
    ids.add(node.id);
  }
  for (const edge of graph.edges) {
    if (!edge || !ids.has(edge.from) || !ids.has(edge.to)) return invalid('边引用');
    if (!['owns', 'contains', 'tests', 'found', 'depends', 'notes'].includes(edge.relation)) return invalid('关系');
  }
  return graph;
}

/** Assets with a finding or a test edge are considered tested for coverage. */
export function computeCoverage(graph: SecurityGraph | null, company?: string): CoverageReport {
  if (!graph) return { company: company || '', assets: 0, withFindings: 0, tested: 0, percent: 0, byCompany: [] };
  const byId = new Map(graph.nodes.map(node => [node.id, node]));
  const assetNodes = graph.nodes.filter(node => node.kind === 'asset');
  const tested = new Set<string>();
  const found = new Set<string>();
  for (const edge of graph.edges) {
    if (!byId.get(edge.to) || byId.get(edge.to)!.kind !== 'asset') continue;
    if (edge.relation === 'found') { tested.add(edge.to); found.add(edge.to); }
    if (edge.relation === 'tests') tested.add(edge.to);
  }
  const groups = new Map<string, { assets: number; tested: number }>();
  for (const asset of assetNodes) {
    // value holds the owning company scope; status holds the asset type.
    const key = asset.value || '';
    const group = groups.get(key) || { assets: 0, tested: 0 };
    group.assets++;
    if (tested.has(asset.id)) group.tested++;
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

export class SecurityGraphStore {
  private graph: SecurityGraph;
  private readonly store: JsonStore<SecurityGraph | null>;
  constructor(private readonly root: string, private readonly directory: string) {
    this.store = new JsonStore(SecurityGraphStore.pathFor(directory, root), () => null);
    const loaded = this.store.loadSync();
    this.graph = loaded ? validate(copy(loaded), root) : {
      version: 1, rootSessionId: root, updatedAt: Date.now(), nodes: [], edges: [],
    };
  }

  static pathFor(directory: string, rootSessionId: string): string {
    return path.join(directory, `${digest(rootSessionId)}.json`);
  }

  static read(directory: string, rootSessionId: string): SecurityGraph | null {
    const store = new JsonStore<SecurityGraph | null>(SecurityGraphStore.pathFor(directory, rootSessionId), () => null);
    const loaded = store.loadSync();
    return loaded ? validate(copy(loaded), rootSessionId) : null;
  }

  get(): SecurityGraph { return copy(this.graph); }

  private save(): void { this.graph.updatedAt = Date.now(); this.store.saveSync(this.graph); }

  private upsert(kind: GraphNodeKind, label: string, value?: string, status?: string): GraphNode {
    const id = nodeId(kind, label);
    const now = Date.now();
    const existing = this.graph.nodes.find(node => node.id === id);
    if (existing) {
      existing.label = label.slice(0, MAX_LABEL);
      if (value !== undefined) existing.value = value;
      if (status !== undefined) existing.status = status;
      existing.updatedAt = now;
      return existing;
    }
    if (this.graph.nodes.length >= MAX_NODES) throw new Error(`安全图节点不能超过 ${MAX_NODES} 个。`);
    const node: GraphNode = { id, kind, label: label.slice(0, MAX_LABEL), ...(value !== undefined ? { value } : {}), ...(status !== undefined ? { status } : {}), createdAt: now, updatedAt: now };
    this.graph.nodes.push(node);
    return node;
  }

  private edge(from: GraphNode, relation: GraphRelation, to: GraphNode): void {
    if (relation === 'owns' || relation === 'contains') {
      if (from.id === to.id) throw new Error('节点不能与自己建立关系。');
      if (relation === 'owns' && from.kind !== 'company') throw new Error('owns 只能从 company 指向资产。');
      if (relation === 'contains' && from.kind !== 'company' && from.kind !== 'asset') throw new Error('contains 只能从 company/asset 发出。');
    }
    if (this.graph.edges.some(edge => edge.from === from.id && edge.relation === relation && edge.to === to.id)) return;
    if (this.graph.edges.length >= MAX_EDGES) throw new Error(`安全图关系不能超过 ${MAX_EDGES} 条。`);
    this.graph.edges.push({ from: from.id, relation, to: to.id, createdAt: Date.now() });
  }

  setCompany(name: string): SecurityGraph {
    const company = normalize(name, 120);
    if (!company) throw new Error('公司名称不能为空。');
    this.upsert('company', company);
    this.graph.company = company;
    this.save();
    return this.get();
  }

  addAsset(value: string, type = 'host', company?: string): GraphNode {
    const label = normalize(value, 500);
    if (!label) throw new Error('资产值不能为空。');
    const scope = normalize(company || this.graph.company, 120);
    const asset = this.upsert('asset', label, scope || undefined, type);
    if (scope) {
      const companyNode = this.upsert('company', scope);
      this.edge(companyNode, 'owns', asset);
    }
    this.save();
    return copy(asset);
  }

  addFinding(target: string, title: string, severity: string): GraphNode {
    const label = normalize(title, 200) || 'finding';
    const finding = this.upsert('finding', `${label} @ ${normalize(target, 300)}`, undefined, severity);
    const asset = this.graph.nodes.find(node => node.kind === 'asset' && node.label === normalize(target, 500));
    if (asset) this.edge(finding, 'found', asset);
    this.save();
    return copy(finding);
  }

  addTask(title: string, status = 'pending'): GraphNode {
    const task = this.upsert('task', normalize(title, 200), undefined, status);
    this.save();
    return copy(task);
  }

  updateTaskStatus(title: string, status: string): void {
    const task = this.graph.nodes.find(node => node.kind === 'task' && node.label === normalize(title, 200));
    if (task) { task.status = status; this.save(); }
  }

  addNote(content: string): GraphNode {
    const note = this.upsert('note', normalize(content, 500), undefined);
    this.save();
    return copy(note);
  }

  link(from: string, relation: GraphRelation, to: string): void {
    const find = (label: string) => {
      const node = this.graph.nodes.find(item => item.label === normalize(label, 500) || item.id === label);
      if (!node) throw new Error(`安全图中没有节点「${String(label).slice(0, 120)}」；先添加资产/公司/发现。`);
      return node;
    };
    this.edge(find(from), relation, find(to));
    this.save();
  }

  list(): SecurityGraph { return this.get(); }

  coverage(company?: string): CoverageReport { return computeCoverage(this.graph, company); }

  format(): string {
    const graph = this.graph;
    const coverage = computeCoverage(graph);
    const byKind = KIND_ORDER.map(kind => `${kind} ${graph.nodes.filter(node => node.kind === kind).length}`).join(' · ');
    const nodes = graph.nodes.slice(0, 200).map(node => `| \`${node.id.slice(0, 24)}\` | ${node.kind} | ${node.label.replace(/\|/g, '\\|')} | ${node.value || '—'} | ${node.status || '—'} |`).join('\n');
    const edges = graph.edges.slice(0, 200).map(edge => {
      const from = graph.nodes.find(node => node.id === edge.from); const to = graph.nodes.find(node => node.id === edge.to);
      return `- ${from?.label || edge.from} —${edge.relation}→ ${to?.label || edge.to}`;
    }).join('\n');
    return `# 安全探索图\n\n- 公司 scope：${graph.company || '未设置（用 company_scope set）'}\n- 节点：${byKind}\n- 资产覆盖率：${coverage.tested}/${coverage.assets}（${coverage.percent}%），有发现：${coverage.withFindings}\n\n| 节点 | 类型 | 标签 | 公司/类型 | 状态 |\n|---|---|---|---|---|\n${nodes || '| — | — | — | — | — |'}\n\n${edges ? `## 关系\n\n${edges}\n` : ''}${coverage.byCompany.length ? `\n## 覆盖率\n\n${coverage.byCompany.map(group => `- ${group.company || '(未归属)'}：${group.tested}/${group.assets}（${group.percent}%）`).join('\n')}\n` : ''}`;
  }
}

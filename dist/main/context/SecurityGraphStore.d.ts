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
    byCompany: Array<{
        company: string;
        assets: number;
        tested: number;
        percent: number;
    }>;
}
/** Assets with a finding or a test edge are considered tested for coverage. */
export declare function computeCoverage(graph: SecurityGraph | null, company?: string): CoverageReport;
export declare class SecurityGraphStore {
    private readonly root;
    private readonly directory;
    private graph;
    private readonly store;
    constructor(root: string, directory: string);
    static pathFor(directory: string, rootSessionId: string): string;
    static read(directory: string, rootSessionId: string): SecurityGraph | null;
    get(): SecurityGraph;
    private save;
    private upsert;
    private edge;
    setCompany(name: string): SecurityGraph;
    addAsset(value: string, type?: string, company?: string): GraphNode;
    addFinding(target: string, title: string, severity: string): GraphNode;
    addTask(title: string, status?: string): GraphNode;
    updateTaskStatus(title: string, status: string): void;
    addNote(content: string): GraphNode;
    link(from: string, relation: GraphRelation, to: string): void;
    list(): SecurityGraph;
    coverage(company?: string): CoverageReport;
    format(): string;
}
//# sourceMappingURL=SecurityGraphStore.d.ts.map
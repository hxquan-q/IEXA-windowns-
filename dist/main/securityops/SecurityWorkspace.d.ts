import { CoverageReport } from '../context/SecurityGraphStore';
import { PostgresUsageStore } from '../persistence/PostgresUsageStore';
import { FindingsStore } from '../context/FindingsStore';
import type { EvidenceStore, EvidenceRecord, AuditAgentSummary } from '../context/EvidenceStore';
import type { AuditTaskPlan } from '../agent/TaskPlanStore';
export interface SecurityWorkspaceOptions {
    rootSessionId: string;
    directory: string;
    workspaceDir: string;
    findings: FindingsStore;
    evidence: EvidenceStore;
    taskPlan?: () => AuditTaskPlan | undefined;
    agents?: () => AuditAgentSummary[];
    approvals?: () => unknown;
    usageStore?: PostgresUsageStore;
}
export interface WorkspaceResult {
    output: string;
    success: boolean;
}
export interface WorkspaceOverview {
    company: string;
    scope: unknown;
    graph: unknown;
    coverage: CoverageReport;
    findings: unknown;
    traffic: unknown;
    evidence: number;
    events: EvidenceRecord[];
    plan: AuditTaskPlan | null;
    health: ReturnType<SecurityWorkspace['health']>;
    pool: unknown;
    approvals: unknown;
}
export declare class SecurityWorkspace {
    private readonly options;
    private readonly scopes;
    private readonly graphStore;
    private readonly blackboard;
    private readonly traffic;
    private readonly proxy;
    private readonly sync;
    private readonly pool;
    private readonly usage?;
    private readonly reports;
    constructor(options: SecurityWorkspaceOptions);
    /** Company scope + authorized engagement scope, root-only for mutation. */
    companyScope(args: Record<string, unknown>, sessionId: string): WorkspaceResult;
    assetGraph(args: Record<string, unknown>, sessionId: string): WorkspaceResult;
    coverage(args?: Record<string, unknown>): {
        output: string;
        coverage: CoverageReport;
        success: boolean;
    };
    blackboardTool(args: Record<string, unknown>, sessionId: string): WorkspaceResult;
    findingsTool(args: Record<string, unknown>, sessionId: string): Promise<WorkspaceResult>;
    pentestReport(sessionId: string): Promise<{
        output: string;
        success: boolean;
        path?: string;
        size?: number;
    }>;
    /** Verify evidence chains through the same store instance semantics. */
    private collectVerification;
    trafficTool(args: Record<string, unknown>): WorkspaceResult;
    proxyTool(args: Record<string, unknown>, sessionId: string): Promise<WorkspaceResult>;
    scopeSentry(args: Record<string, unknown>): Promise<WorkspaceResult>;
    llmPool(args: Record<string, unknown>): WorkspaceResult;
    usageDb(args: Record<string, unknown>): Promise<WorkspaceResult>;
    health(): {
        status: string;
        rootSessionId: string;
        company: string;
        assets: number;
        findings: number;
        traffic: number;
        proxy: {
            running: boolean;
            address?: string;
        };
        scope: boolean;
        usageBackend: string;
        pool: Array<{
            profileId: string;
            health: string;
            failures: number;
        }>;
        uptimeSeconds: number;
    };
    overview(sessionId: string): Promise<WorkspaceOverview>;
    close(): Promise<void>;
}
//# sourceMappingURL=SecurityWorkspace.d.ts.map
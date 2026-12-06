import type { AuditTaskPlan } from '../agent/TaskPlanStore';
export interface AuditFindingSummary {
    severity: string;
    category: string;
    title: string;
    target: string;
    evidence: string;
}
export interface AuditAgentSummary {
    id: string;
    parentId: string;
    depth: number;
    status: string;
    nickname: string;
    role?: string;
    prompt: string;
    output: string;
    inputTokens: number;
    outputTokens: number;
    createdAt: number;
    updatedAt: number;
    error?: string;
}
export interface EvidenceRecord {
    ts: number;
    sessionId: string;
    rootSessionId?: string;
    toolCallId: string;
    tool: string;
    status: string;
    success: boolean;
    durationMs: number;
    argsSha256: string;
    outputSha256: string;
    outputChars: number;
    artifacts?: Array<{
        path?: string;
        kind?: string;
        size?: number;
    }>;
    previousHash: string;
    hash: string;
    /** Execution timeline class; absent means a tool execution. */
    kind?: 'tool' | 'task' | 'agent';
    /** Task id or agent id the event belongs to. */
    subjectId?: string;
    /** Short human label for the timeline (task title, agent nickname). */
    label?: string;
}
export declare class EvidenceStore {
    private readonly root;
    private queue;
    constructor(root: string);
    private file;
    append(input: Omit<EvidenceRecord, 'previousHash' | 'hash'>): Promise<EvidenceRecord | null>;
    read(sessionId: string): Promise<EvidenceRecord[]>;
    readAll(rootSessionId: string): Promise<EvidenceRecord[]>;
    verify(records: EvidenceRecord[]): {
        ok: boolean;
        brokenAt?: number;
    };
    report(sessionId: string, agents?: AuditAgentSummary[], plan?: AuditTaskPlan, findings?: AuditFindingSummary[], findingsVerified?: {
        ok: boolean;
        broken?: string;
    }): Promise<{
        path: string;
        recordCount: number;
        verified: boolean;
        size: number;
    }>;
}
export declare function evidenceDigest(value: unknown): string;
//# sourceMappingURL=EvidenceStore.d.ts.map
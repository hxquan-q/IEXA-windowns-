export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingStatus = 'open' | 'retesting' | 'fixed' | 'accepted' | 'false_positive';
export interface FindingRetest {
    status: 'passed' | 'failed' | 'inconclusive';
    evidence: string;
    ts: number;
}
export interface SecurityFinding {
    id: string;
    /** Stable lifecycle key shared by create/update/retest records. */
    findingId?: string;
    ts: number;
    sessionId: string;
    rootSessionId: string;
    severity: FindingSeverity;
    category: string;
    title: string;
    target: string;
    /** Redacted evidence; secrets and passwords must never be copied here. */
    evidence: string;
    status?: FindingStatus;
    /** Reproduction steps supplied by the user; never contains credentials. */
    poc?: string;
    retest?: FindingRetest;
    source: string;
    previousHash: string;
    hash: string;
}
export interface FindingSummary {
    id?: string;
    findingId?: string;
    severity: FindingSeverity;
    category: string;
    title: string;
    target: string;
    evidence: string;
    status?: FindingStatus;
    poc?: string;
    retest?: FindingRetest;
}
export declare class FindingsStore {
    private readonly root;
    private queue;
    constructor(root: string);
    private file;
    append(input: Omit<SecurityFinding, 'id' | 'ts' | 'previousHash' | 'hash'> & {
        ts?: number;
    }): Promise<SecurityFinding | null>;
    read(sessionId: string): Promise<SecurityFinding[]>;
    verify(findings: SecurityFinding[]): {
        ok: boolean;
        brokenAt?: number;
    };
    /** Verify every per-session findings chain that belongs to the root session. */
    verifyAll(rootSessionId: string): Promise<{
        ok: boolean;
        broken?: string;
    }>;
    /** Aggregate findings for one root session across its agent chains. */
    summary(rootSessionId: string): Promise<FindingSummary[]>;
    /** One latest lifecycle record per finding, newest first. */
    lifecycle(rootSessionId: string): Promise<FindingSummary[]>;
    getFinding(rootSessionId: string, findingId: string): Promise<FindingSummary | null>;
    format(findings: FindingSummary[]): string;
}
//# sourceMappingURL=FindingsStore.d.ts.map
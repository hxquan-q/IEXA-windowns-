import type { SecurityGraphStore } from '../context/SecurityGraphStore';
import type { FindingSummary } from '../context/FindingsStore';
interface SyncConfig {
    baseUrl: string;
    token: string;
}
export declare function scopeSentryConfig(env?: NodeJS.ProcessEnv): SyncConfig | null;
export declare class ScopeSentrySync {
    private readonly graph;
    constructor(graph: SecurityGraphStore);
    configured(): boolean;
    pull(config?: SyncConfig | null): Promise<{
        output: string;
        success: boolean;
    }>;
    push(findings: FindingSummary[], config?: SyncConfig | null): Promise<{
        output: string;
        success: boolean;
    }>;
}
export {};
//# sourceMappingURL=ScopeSentrySync.d.ts.map
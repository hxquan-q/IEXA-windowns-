export interface UsageSample {
    ts?: number;
    sessionId: string;
    profileId: string;
    provider: string;
    model: string;
    inputTokens: number;
    outputTokens: number;
    requests?: number;
}
export interface UsageAggregate {
    profileId: string;
    provider: string;
    model: string;
    inputTokens: number;
    outputTokens: number;
    requests: number;
}
export declare class PostgresUsageStore {
    private readonly env;
    private pool?;
    private closed;
    constructor(env?: NodeJS.ProcessEnv);
    configured(): boolean;
    private get connection();
    record(sample: UsageSample): Promise<void>;
    summary(options?: {
        since?: number;
        limit?: number;
    }): Promise<UsageAggregate[]>;
    close(): Promise<void>;
}
//# sourceMappingURL=PostgresUsageStore.d.ts.map
export type PoolHealth = 'unknown' | 'healthy' | 'unhealthy';
export interface PoolMember {
    profileId: string;
    model: string;
    health: PoolHealth;
    successes: number;
    failures: number;
    lastCheckedAt?: number;
    lastError?: string;
    updatedAt: number;
}
export interface LlmPoolState {
    version: 1;
    members: PoolMember[];
}
export declare class LlmPool {
    private readonly file;
    private readonly store;
    constructor(file: string);
    private load;
    list(): PoolMember[];
    add(profileId: string, model: string): PoolMember;
    mark(profileId: string, health: PoolHealth, note?: string): PoolMember;
    /** Record a provider outcome so the pool reflects real availability. */
    record(profileId: string, success: boolean, note?: string): void;
    select(preferred?: string): PoolMember | null;
    format(): string;
}
//# sourceMappingURL=LlmPool.d.ts.map
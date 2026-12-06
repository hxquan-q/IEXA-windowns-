export declare const SECURITY_CAPABILITIES: readonly ["scan", "web", "exploit", "defense"];
export type SecurityCapability = (typeof SECURITY_CAPABILITIES)[number];
export interface EngagementScope {
    version: 1;
    rootSessionId: string;
    statement: string;
    targets: string[];
    capabilities: SecurityCapability[];
    maxRequestsPerSecond: number;
    expiresAt: number;
    createdAt: number;
    updatedAt: number;
}
export declare function normalizeHost(value: string): string | null;
/** True when the declared scope covers this target (exact, subdomain or CIDR). */
export declare function scopeCovers(target: string, rule: string): boolean;
export interface EngagementScopeOptions {
    directory: string;
    rootSessionId: string;
    now?: () => number;
}
export declare class EngagementScopeStore {
    private readonly options;
    private readonly store;
    private readonly now;
    constructor(options: EngagementScopeOptions);
    static pathFor(directory: string, rootSessionId: string): string;
    static read(directory: string, rootSessionId: string): EngagementScope | null;
    get(): EngagementScope | null;
    set(input: Record<string, unknown>): EngagementScope;
    clear(): boolean;
    /** Throws unless a live scope declares this capability (local defensive scans). */
    authorizeCapability(capability: SecurityCapability): EngagementScope;
    /** Throws unless the target and capability are explicitly in the live scope. */
    authorize(target: string, capability: SecurityCapability): EngagementScope;
    format(scope?: EngagementScope | null): string;
}
//# sourceMappingURL=EngagementScope.d.ts.map
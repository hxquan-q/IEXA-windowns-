import type { FindingsStore } from '../context/FindingsStore';
export interface SecurityToolkitOptions {
    rootSessionId: string;
    scopeDirectory: string;
    workspaceDir: string;
    findings?: FindingsStore;
    now?: () => number;
}
interface ToolResult {
    output: string;
    success: boolean;
}
export declare class SecurityToolkit {
    private readonly options;
    private readonly scopes;
    private readonly now;
    constructor(options: SecurityToolkitOptions);
    /** The root agent declares or inspects the engagement scope. */
    scope(args: Record<string, unknown>, sessionId: string): ToolResult;
    vulnerabilityScan(args: Record<string, unknown>, sessionId: string, signal: AbortSignal): Promise<ToolResult>;
    private scanPorts;
    private probePort;
    private scanTls;
    private scanWeb;
    /**
     * Bounded verification of a suspected injection point: one safe marker for
     * reflected output and one single quote compared with a baseline for a
     * database error signature. It never chains a payload, bypasses a control or
     * extracts data; a hit is a signal for manual confirmation, not an exploit.
     */
    vulnerabilityCheck(args: Record<string, unknown>, sessionId: string, signal: AbortSignal): Promise<ToolResult>;
    defenseReview(args: Record<string, unknown>, sessionId: string, signal: AbortSignal): Promise<ToolResult>;
    private scanWorkspace;
    private requireUrl;
    private request;
    private found;
}
export {};
//# sourceMappingURL=SecurityToolkit.d.ts.map
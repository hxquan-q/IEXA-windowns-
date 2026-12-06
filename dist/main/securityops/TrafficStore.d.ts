export interface TrafficRecord {
    id: string;
    ts: number;
    sessionId: string;
    method: string;
    url: string;
    status: number;
    requestHeaders: Record<string, string>;
    responseHeaders: Record<string, string>;
    requestBody: string;
    responseBody: string;
    requestBytes: number;
    responseBytes: number;
    source: 'scan' | 'proxy' | 'manual';
}
export interface TrafficInput {
    sessionId: string;
    method: string;
    url: string;
    status: number;
    requestHeaders?: Record<string, unknown>;
    responseHeaders?: Record<string, unknown>;
    requestBody?: string;
    responseBody?: string;
    source?: TrafficRecord['source'];
    ts?: number;
}
/** Keep protocol shape while removing credentials and cookie values. */
export declare function redactHeaders(headers: Record<string, unknown> | undefined): Record<string, string>;
export declare class TrafficStore {
    private readonly root;
    private readonly directory;
    private readonly store;
    constructor(root: string, directory: string);
    static pathFor(directory: string, rootSessionId: string): string;
    static read(directory: string, rootSessionId: string): TrafficRecord[];
    private readAll;
    append(input: TrafficInput): TrafficRecord;
    list(limit?: number): TrafficRecord[];
    get(id: string): TrafficRecord | undefined;
    format(limit?: number): string;
}
//# sourceMappingURL=TrafficStore.d.ts.map
import type { EngagementScopeStore } from './EngagementScope';
import type { TrafficStore } from './TrafficStore';
export declare class InterceptProxy {
    private readonly scopes;
    private readonly traffic;
    private readonly rootSessionId;
    private server?;
    private address?;
    private readonly sockets;
    constructor(scopes: EngagementScopeStore, traffic: TrafficStore, rootSessionId: string);
    start(): Promise<{
        address: string;
        port: number;
    }>;
    status(): {
        running: boolean;
        address?: string;
    };
    stop(): Promise<void>;
    private handle;
    private tunnel;
    private trafficSession;
}
//# sourceMappingURL=InterceptProxy.d.ts.map
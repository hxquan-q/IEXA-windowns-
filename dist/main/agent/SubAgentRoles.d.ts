export declare const SUB_AGENT_ROLES: readonly ["general", "planner", "recon", "auditor", "implementer", "verifier", "reporter"];
export type SubAgentRole = (typeof SUB_AGENT_ROLES)[number];
export declare const ROLE_INSTRUCTIONS: Record<string, string>;
export declare function isSubAgentRole(value: unknown): value is SubAgentRole;
//# sourceMappingURL=SubAgentRoles.d.ts.map
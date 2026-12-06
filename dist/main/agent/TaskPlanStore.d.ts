export type TaskPlanStatus = 'pending' | 'ready' | 'in_progress' | 'interrupted' | 'blocked' | 'completed' | 'failed' | 'cancelled';
export interface TaskPlanItem {
    id: string;
    title: string;
    objective: string;
    role: string;
    status: TaskPlanStatus;
    dependsOn: string[];
    assignedAgentId?: string;
    note?: string;
    createdAt: number;
    updatedAt: number;
    startedAt?: number;
    finishedAt?: number;
}
export interface TaskPlan {
    version: 1;
    rootSessionId: string;
    title: string;
    objective: string;
    createdAt: number;
    updatedAt: number;
    revision: number;
    tasks: TaskPlanItem[];
}
export interface TaskPlanChange {
    action: 'create' | 'add' | 'update' | 'bind' | 'resume' | 'recover' | 'reconcile';
    /** Session that caused the transition (root or a child). */
    actor: string;
    task: TaskPlanItem;
}
export interface TaskPlanOptions {
    /** Directory holding one plan file per root session. */
    directory: string;
    rootSessionId: string;
    onChange?: (change: TaskPlanChange) => void;
    now?: () => number;
    maxTasks?: number;
}
/** What a child agent needs to start a ready task. */
export interface TaskAssignment {
    id: string;
    title: string;
    objective: string;
    role: string;
    status: string;
    dependencyNotes: string[];
}
export interface AuditTaskSummary {
    id: string;
    title: string;
    status: string;
    role: string;
    dependsOn: string[];
    assignedAgentId?: string;
    note?: string;
}
export interface AuditTaskPlan {
    title: string;
    objective: string;
    tasks: AuditTaskSummary[];
}
export declare class TaskPlanStore {
    private readonly options;
    private plan;
    private readonly store;
    private readonly now;
    private readonly maxTasks;
    private listener?;
    constructor(options: TaskPlanOptions);
    static storePath(directory: string, rootSessionId: string): string;
    /** Read a plan without creating a store; null when the session never had one. */
    static read(directory: string, rootSessionId: string, maxTasks?: number): TaskPlan | null;
    private static validate;
    setOnChange(listener: (change: TaskPlanChange) => void): void;
    get(): TaskPlan | null;
    find(id: string): TaskPlanItem | undefined;
    /** Task + dependency context a child needs before starting; null if unknown. */
    taskForAgent(id: string): TaskAssignment | null;
    create(input: Record<string, unknown>, actor: string): TaskPlan;
    add(input: Record<string, unknown>, actor: string): TaskPlan;
    update(id: string, patch: Record<string, unknown>, actor: string): TaskPlanItem;
    resume(id: string, actor: string, note?: string): TaskPlanItem;
    /** Mark interrupted tasks on load; call once after construction (root only). */
    recover(actor: string): TaskPlanItem[];
    reconcileAgents(agents: Array<{
        id: string;
        status: string;
    }>, actor: string): TaskPlanItem[];
    bindTask(id: string, agentId: string, actor: string): TaskPlanItem;
    summary(): AuditTaskPlan | null;
    format(): string;
    formatNext(limit?: number): string;
    private appendTasks;
    private dependenciesDone;
    private transition;
    private refresh;
    private mutate;
    private commit;
}
//# sourceMappingURL=TaskPlanStore.d.ts.map
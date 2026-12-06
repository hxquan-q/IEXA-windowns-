export type BlackboardKind = 'note' | 'fact' | 'decision' | 'task' | 'finding';
export interface BlackboardEntry {
    id: string;
    ts: number;
    author: string;
    kind: BlackboardKind;
    content: string;
}
export declare class BlackboardStore {
    private readonly root;
    private readonly directory;
    private readonly store;
    constructor(root: string, directory: string);
    static pathFor(directory: string, rootSessionId: string): string;
    private readAll;
    static read(directory: string, rootSessionId: string): BlackboardEntry[];
    set(author: string, content: unknown, kind?: BlackboardKind): BlackboardEntry;
    list(): BlackboardEntry[];
    clear(): number;
    format(): string;
}
//# sourceMappingURL=BlackboardStore.d.ts.map
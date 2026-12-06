"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.BlackboardStore = void 0;
// =============================================================================
// Shared blackboard
//
// One bounded, durable note board per root session. Parent and child agents share
// it to pass confirmed facts, decisions and task outcomes without copying whole
// transcripts; entries are append-only with an author and a kind, and never hold
// credentials. Children inherit the root board through the shared runtime.
// =============================================================================
const path = __importStar(require("path"));
const crypto_1 = require("crypto");
const JsonStore_1 = require("../persistence/JsonStore");
const MAX_ENTRIES = 200;
const MAX_CONTENT = 4_000;
const KINDS = ['note', 'fact', 'decision', 'task', 'finding'];
const digest = (value) => (0, crypto_1.createHash)('sha256').update(value).digest('hex').slice(0, 16);
function validate(entries, root) {
    const invalid = () => { throw new Error(`黑板存档结构异常，原文件已保留（${root.slice(0, 8)}）。`); };
    if (!Array.isArray(entries) || entries.length > MAX_ENTRIES)
        return invalid();
    const ids = new Set();
    for (const entry of entries) {
        if (!entry || typeof entry !== 'object' || Array.isArray(entry))
            return invalid();
        const item = entry;
        if (typeof item.id !== 'string' || !item.id || ids.has(item.id))
            return invalid();
        if (!Number.isFinite(item.ts) || typeof item.author !== 'string' || !item.author)
            return invalid();
        if (!KINDS.includes(item.kind) || typeof item.content !== 'string' || !item.content || item.content.length > MAX_CONTENT)
            return invalid();
        ids.add(item.id);
    }
    return entries;
}
class BlackboardStore {
    root;
    directory;
    store;
    constructor(root, directory) {
        this.root = root;
        this.directory = directory;
        this.store = new JsonStore_1.JsonStore(BlackboardStore.pathFor(directory, root), () => []);
    }
    static pathFor(directory, rootSessionId) {
        return path.join(directory, `${digest(rootSessionId)}.json`);
    }
    readAll() {
        const loaded = this.store.loadSync();
        return loaded ? validate(loaded, this.root) : [];
    }
    static read(directory, rootSessionId) {
        const store = new JsonStore_1.JsonStore(BlackboardStore.pathFor(directory, rootSessionId), () => []);
        const loaded = store.loadSync();
        return loaded ? validate(loaded, rootSessionId) : [];
    }
    set(author, content, kind = 'note') {
        const text = String(content || '').trim();
        if (!text)
            throw new Error('黑板内容不能为空。');
        if (text.length > MAX_CONTENT)
            throw new Error(`黑板内容不能超过 ${MAX_CONTENT} 字符；把大段材料用 file_write 落盘后写路径。`);
        if (!KINDS.includes(kind))
            throw new Error(`kind 只能是 ${KINDS.join(' / ')}。`);
        const entries = this.readAll();
        if (entries.length >= MAX_ENTRIES)
            throw new Error(`黑板条目不能超过 ${MAX_ENTRIES} 条；先清理旧结论。`);
        const entry = { id: `bb_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`, ts: Date.now(), author, kind, content: text };
        entries.push(entry);
        this.store.saveSync(entries);
        return { ...entry };
    }
    list() { return this.readAll().map(entry => ({ ...entry })); }
    clear() {
        const entries = this.readAll();
        this.store.saveSync([]);
        return entries.length;
    }
    format() {
        const entries = this.readAll();
        if (!entries.length)
            return '(黑板还没有内容；用 blackboard action=set 写入共享结论。)';
        return `# 共享黑板（${entries.length} 条）\n\n| 时间 (UTC) | 作者 | 类型 | 内容 |\n|---|---|---|---|\n${entries.map(entry => `| ${new Date(entry.ts).toISOString().slice(0, 19).replace('T', ' ')} | \`${entry.author.slice(0, 8)}\` | ${entry.kind} | ${entry.content.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').slice(0, 1000)} |`).join('\n')}`;
    }
}
exports.BlackboardStore = BlackboardStore;
//# sourceMappingURL=BlackboardStore.js.map
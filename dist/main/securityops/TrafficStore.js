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
exports.TrafficStore = void 0;
exports.redactHeaders = redactHeaders;
// =============================================================================
// Pentest traffic recording
//
// Native counterpart of ARTEX traffic records: bounded request/response snapshots
// produced by the authorized scan tools and the local interception proxy. Header
// values that identify a caller (Authorization, Cookie, Proxy-Authorization,
// Set-Cookie) are redacted before storage; bodies keep only a short prefix.
//
// Records are JSONL so the common append path does not read and stringify the
// whole traffic history. Older JSON-array files are migrated on first read;
// compaction still rewrites the bounded file when the retention cap is reached.
// =============================================================================
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
const crypto_1 = require("crypto");
const MAX_RECORDS = 2_000;
const MAX_BODY = 4_096;
const MAX_HEADER = 300;
const SECRET_HEADERS = new Set(['authorization', 'cookie', 'set-cookie', 'proxy-authorization', 'x-api-key']);
const digest = (value) => (0, crypto_1.createHash)('sha256').update(value).digest('hex').slice(0, 16);
const truncate = (value, max) => String(value ?? '').slice(0, max);
/** Keep protocol shape while removing credentials and cookie values. */
function redactHeaders(headers) {
    const result = {};
    for (const [rawName, rawValue] of Object.entries(headers || {})) {
        const name = rawName.toLowerCase().slice(0, 80);
        const value = Array.isArray(rawValue) ? rawValue.join(', ') : String(rawValue ?? '');
        result[name] = SECRET_HEADERS.has(name) ? `[redacted ${digest(value)}]` : truncate(value, MAX_HEADER);
    }
    return result;
}
function validate(records, root) {
    const invalid = () => { throw new Error(`流量记录存档结构异常，原文件已保留（${root.slice(0, 8)}）。`); };
    if (!Array.isArray(records) || records.length > MAX_RECORDS)
        return invalid();
    for (const record of records) {
        if (!record || typeof record !== 'object' || Array.isArray(record))
            return invalid();
        const item = record;
        if (typeof item.id !== 'string' || !item.id || typeof item.url !== 'string' || !item.url)
            return invalid();
        if (!['scan', 'proxy', 'manual'].includes(item.source))
            return invalid();
    }
    return records;
}
function parseRecords(raw, root) {
    const trimmed = raw.trim();
    if (!trimmed)
        return { records: [], legacyArray: false };
    if (trimmed.startsWith('['))
        return { records: validate(JSON.parse(trimmed), root), legacyArray: true };
    return {
        records: validate(trimmed.split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line)), root),
        legacyArray: false,
    };
}
function serializeRecords(records) {
    return records.length ? records.map(record => JSON.stringify(record)).join('\n') + '\n' : '';
}
class TrafficStore {
    root;
    directory;
    file;
    count;
    constructor(root, directory) {
        this.root = root;
        this.directory = directory;
        this.file = TrafficStore.pathFor(directory, root);
    }
    static pathFor(directory, rootSessionId) {
        return path.join(directory, `${digest(rootSessionId)}.jsonl`);
    }
    static legacyPathFor(directory, rootSessionId) {
        return path.join(directory, `${digest(rootSessionId)}.json`);
    }
    static read(directory, rootSessionId) {
        const file = TrafficStore.pathFor(directory, rootSessionId);
        const legacy = TrafficStore.legacyPathFor(directory, rootSessionId);
        const source = fs.existsSync(file) ? file : legacy;
        if (!fs.existsSync(source))
            return [];
        return parseRecords(fs.readFileSync(source, 'utf8'), rootSessionId).records;
    }
    sourceFile() {
        return fs.existsSync(this.file) ? this.file : TrafficStore.legacyPathFor(this.directory, this.root);
    }
    writeAll(records) {
        fs.mkdirSync(this.directory, { recursive: true });
        const temporary = `${this.file}.tmp`;
        fs.writeFileSync(temporary, serializeRecords(records), 'utf8');
        try {
            fs.renameSync(temporary, this.file);
        }
        catch {
            try {
                fs.copyFileSync(temporary, this.file);
                fs.rmSync(temporary, { force: true });
            }
            catch {
                fs.rmSync(temporary, { force: true });
                throw new Error('流量记录保存失败。');
            }
        }
        this.count = records.length;
    }
    readAll() {
        const source = this.sourceFile();
        if (!fs.existsSync(source))
            return [];
        const parsed = parseRecords(fs.readFileSync(source, 'utf8'), this.root);
        if (parsed.legacyArray || source !== this.file)
            this.writeAll(parsed.records);
        this.count = parsed.records.length;
        return parsed.records;
    }
    recordCount() {
        if (this.count === undefined)
            this.count = this.readAll().length;
        return this.count;
    }
    append(input) {
        const url = String(input.url || '').trim();
        if (!url)
            throw new Error('流量 URL 不能为空。');
        const record = {
            id: `traffic_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`,
            ts: input.ts ?? Date.now(), sessionId: input.sessionId, method: String(input.method || 'GET').toUpperCase().slice(0, 12),
            url: url.slice(0, 2_000), status: Number(input.status) || 0,
            requestHeaders: redactHeaders(input.requestHeaders), responseHeaders: redactHeaders(input.responseHeaders),
            requestBody: truncate(input.requestBody, MAX_BODY), responseBody: truncate(input.responseBody, MAX_BODY),
            requestBytes: Buffer.byteLength(String(input.requestBody || '')), responseBytes: Buffer.byteLength(String(input.responseBody || '')),
            source: input.source || 'manual',
        };
        fs.mkdirSync(this.directory, { recursive: true });
        if (this.recordCount() >= MAX_RECORDS) {
            const records = this.readAll();
            if (records.length >= MAX_RECORDS)
                records.splice(0, records.length - MAX_RECORDS + 1);
            records.push(record);
            this.writeAll(records);
        }
        else {
            fs.appendFileSync(this.file, JSON.stringify(record) + '\n', 'utf8');
            this.count = (this.count || 0) + 1;
        }
        return { ...record };
    }
    list(limit = 20) {
        return this.readAll().slice(-Math.min(Math.max(1, limit), 100)).map(record => ({ ...record }));
    }
    get(id) {
        const record = this.readAll().find(item => item.id === id);
        return record ? { ...record } : undefined;
    }
    format(limit = 20) {
        const records = this.list(limit);
        if (!records.length)
            return '(还没有流量记录；扫描、代理与浏览器请求会记录脱敏摘要。)';
        return `# 流量记录（最近 ${records.length} 条）\n\n| id | 时间 (UTC) | 来源 | 方法 | 状态 | URL | 请求 | 响应 |\n|---|---|---|---|---:|---|---:|---:|\n${records.map(record => `| \`${record.id}\` | ${new Date(record.ts).toISOString().slice(0, 19).replace('T', ' ')} | ${record.source} | ${record.method} | ${record.status} | ${record.url.replace(/\|/g, '\\|').slice(0, 160)} | ${record.requestBytes}B | ${record.responseBytes}B |`).join('\n')}\n\n凭据类请求头已脱敏；正文只保留前缀。用 traffic action=get id=… 查看单条。`;
    }
}
exports.TrafficStore = TrafficStore;
//# sourceMappingURL=TrafficStore.js.map
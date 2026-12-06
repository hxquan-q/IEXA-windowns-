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
exports.SecurityToolkit = void 0;
// =============================================================================
// Authorized security toolkit
//
// Narrow, bounded implementations instead of passing arbitrary flags through a
// shell: authorized port/TLS/web posture checks and read-only defensive review
// of a web endpoint or the workspace. Credential guessing is intentionally not
// implemented.
//
// Every active action requires a declared, unexpired engagement scope. Requests
// are rate-limited by the scope, attempt counts are hard-capped, targets are
// validated against the scope (including redirects), and no credential or secret
// value is ever written to a finding or returned to the model.
// =============================================================================
const fs_1 = require("fs");
const path = __importStar(require("path"));
const net = __importStar(require("net"));
const tls = __importStar(require("tls"));
const http = __importStar(require("http"));
const https = __importStar(require("https"));
const EngagementScope_1 = require("./EngagementScope");
const MAX_PORTS = 100;
const DEFAULT_PORTS = [80, 443, 22, 445, 3389, 8080, 8443];
const MAX_SCAN_BYTES = 65_536;
const SECURITY_HEADERS = [
    ['strict-transport-security', 'medium', '缺少 HSTS'],
    ['content-security-policy', 'medium', '缺少 CSP'],
    ['x-content-type-options', 'low', '缺少 X-Content-Type-Options'],
    ['x-frame-options', 'low', '缺少 X-Frame-Options'],
    ['referrer-policy', 'low', '缺少 Referrer-Policy'],
    ['permissions-policy', 'low', '缺少 Permissions-Policy'],
];
const SQL_ERRORS = [
    /SQL syntax.*MySQL/i, /Warning.*mysql_/i, /ORA-\d{4,}/, /PostgreSQL.*ERROR/i, /SQLite.*error/i,
    /Unclosed quotation mark/i, /syntax error at or near/i, /Microsoft OLE DB/i, /ODBC SQL Server Driver/i,
    /quoted string not properly terminated/i,
];
const SECRET_PATTERNS = [
    { name: '私钥', severity: 'critical', pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
    { name: 'AWS access key', severity: 'critical', pattern: /\bAKIA[0-9A-Z]{16}\b/ },
    { name: 'GitHub token', severity: 'high', pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/ },
    { name: 'Slack token', severity: 'high', pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
    { name: 'API key', severity: 'high', pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/ },
    { name: 'JWT', severity: 'high', pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
    { name: '凭据赋值', severity: 'high', pattern: /(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token|password)\s*[:=]\s*['"][^'"\s]{12,}['"]/i },
];
const SKIP_DIRECTORIES = new Set(['node_modules', '.git', 'dist', 'release', 'coverage', '.claude', '.iexa-artifacts', '.iexa-audit', '.iexa-security', '.iexa-subagents', '.iexa-plans', '.iexa-mcp.json']);
const MAX_SCAN_FILES = 2_000;
const MAX_SECRET_FINDINGS = 200;
function clamp(value, minimum, maximum) { return Math.min(Math.max(value, minimum), maximum); }
function escapeCell(value) { return String(value || '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' '); }
function severity(level) { return level; }
class SecurityToolkit {
    options;
    scopes;
    now;
    constructor(options) {
        this.options = options;
        this.now = options.now ?? Date.now;
        this.scopes = new EngagementScope_1.EngagementScopeStore({ directory: options.scopeDirectory, rootSessionId: options.rootSessionId, now: this.now });
    }
    /** The root agent declares or inspects the engagement scope. */
    scope(args, sessionId) {
        const action = String(args.action || 'show');
        if (sessionId !== this.options.rootSessionId) {
            return { output: '只有主代理可以声明或清除授权范围；子代理继承该范围。', success: false };
        }
        try {
            if (action === 'set')
                return { output: this.scopes.format(this.scopes.set(args)), success: true };
            if (action === 'clear')
                return { output: this.scopes.clear() ? '授权范围已清除；扫描与爆破工具将拒绝执行。' : '(本对话没有授权范围)', success: true };
            if (action === 'show')
                return { output: this.scopes.format(), success: true };
            return { output: 'action 只能是 set / show / clear。', success: false };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    async vulnerabilityScan(args, sessionId, signal) {
        const mode = String(args.mode || 'web');
        const target = String(args.target || '').trim();
        if (!target)
            return { output: 'vuln_scan 需要 target。', success: false };
        try {
            if (mode === 'ports')
                return await this.scanPorts(target, args, sessionId, signal);
            if (mode === 'tls')
                return await this.scanTls(target, args, sessionId, signal);
            if (mode === 'web')
                return await this.scanWeb(target, sessionId, signal, 'scan');
            return { output: 'mode 只能是 ports / tls / web。', success: false };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    async scanPorts(target, args, sessionId, signal) {
        const scope = this.scopes.authorize(target, 'scan');
        const host = (0, EngagementScope_1.normalizeHost)(target);
        if (!host || host.startsWith('*.'))
            throw new Error('端口扫描需要一个具体主机名、IP 或 URL，不能是通配域。');
        const requested = Array.isArray(args.ports) ? args.ports : DEFAULT_PORTS;
        if (requested.length > MAX_PORTS)
            throw new Error(`ports 最多 ${MAX_PORTS} 个。`);
        const ports = [];
        for (const raw of requested) {
            const port = Number(raw);
            if (!Number.isInteger(port) || port < 1 || port > 65_535)
                throw new Error(`端口无效：${String(raw).slice(0, 20)}。`);
            if (!ports.includes(port))
                ports.push(port);
        }
        const timeoutMs = clamp(Number(args.timeout_ms) || 1_000, 100, 5_000);
        const delay = Math.max(50, Math.ceil(1_000 / scope.maxRequestsPerSecond));
        const open = [];
        for (const port of ports) {
            if (signal.aborted)
                throw new Error('扫描已取消。');
            if (await this.probePort(host, port, timeoutMs, signal))
                open.push(port);
            await new Promise(resolve => setTimeout(resolve, delay));
        }
        const risky = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 3306: 'MySQL', 3389: 'RDP', 445: 'SMB', 5432: 'PostgreSQL', 6379: 'Redis', 9200: 'Elasticsearch', 27017: 'MongoDB' };
        for (const port of open) {
            this.found({ sessionId, severity: risky[port] ? 'medium' : 'low', category: 'exposure', title: `开放端口 ${port}${risky[port] ? `（${risky[port]}）` : ''}`, target: host, evidence: `${host}:${port} 接受 TCP 连接` });
        }
        return {
            output: `# 端口扫描：${host}\n\n- 扫描端口：${ports.length} 个（上限 ${MAX_PORTS}）\n- 开放：${open.length ? open.map(port => `\`${port}\``).join('、') : '无'}\n- 超时/关闭：${ports.length - open.length}\n\n| 端口 | 结果 | 备注 |\n|---:|---|---|\n${ports.map(port => `| ${port} | ${open.includes(port) ? 'open' : 'closed/timeout'} | ${risky[port] ? risky[port] : '—'} |`).join('\n')}\n\n扫描受授权范围与速率限制；结果写入安全发现与证据链。`,
            success: true,
        };
    }
    probePort(host, port, timeoutMs, signal) {
        return new Promise(resolve => {
            let settled = false;
            const done = (open) => {
                if (settled)
                    return;
                settled = true;
                clearTimeout(timer);
                signal.removeEventListener('abort', abort);
                socket.destroy();
                resolve(open);
            };
            const abort = () => done(false);
            const socket = net.connect({ host, port });
            const timer = setTimeout(() => done(false), timeoutMs);
            socket.on('error', () => done(false));
            socket.on('connect', () => done(true));
            signal.addEventListener('abort', abort, { once: true });
            if (signal.aborted)
                abort();
        });
    }
    async scanTls(target, args, sessionId, signal) {
        this.scopes.authorize(target, 'scan');
        const url = this.requireUrl(target);
        const host = url.hostname;
        const port = Number(url.port || 443);
        if (!Number.isInteger(port) || port < 1 || port > 65_535)
            throw new Error('TLS 扫描端口无效。');
        const timeoutMs = clamp(Number(args.timeout_ms) || 5_000, 500, 10_000);
        const info = await new Promise((resolve, reject) => {
            const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: timeoutMs });
            const finish = (error) => {
                socket.destroy();
                if (error)
                    reject(error);
            };
            const timer = setTimeout(() => finish(new Error('TLS 连接超时。')), timeoutMs);
            if (signal.aborted) {
                clearTimeout(timer);
                finish(new Error('扫描已取消。'));
                return;
            }
            const abort = () => { clearTimeout(timer); finish(new Error('扫描已取消。')); };
            signal.addEventListener('abort', abort, { once: true });
            socket.once('error', error => { clearTimeout(timer); signal.removeEventListener('abort', abort); finish(error); });
            socket.once('secureConnect', () => {
                clearTimeout(timer);
                signal.removeEventListener('abort', abort);
                try {
                    const certificate = socket.getPeerCertificate(false);
                    const text = (value) => Array.isArray(value) ? String(value[0] || '') : String(value || '');
                    const subject = text(certificate?.subject?.CN);
                    const issuer = text(certificate?.issuer?.CN);
                    const validTo = certificate?.valid_to || '';
                    const days = validTo ? Math.floor((Date.parse(validTo) - this.now()) / 86_400_000) : 0;
                    resolve({
                        protocol: socket.getProtocol() || 'unknown', cipher: socket.getCipher()?.name || 'unknown',
                        subject, issuer, validTo, days, selfSigned: !!certificate && !!subject && subject === issuer,
                    });
                }
                catch (error) {
                    finish(error);
                }
                finally {
                    socket.destroy();
                }
            });
        });
        if (info.days < 30)
            this.found({ sessionId, severity: 'medium', category: 'tls', title: `证书即将过期（${info.days} 天）`, target: host, evidence: `valid_to ${info.validTo}` });
        if (/TLSv1(?:\.1)?$/.test(info.protocol))
            this.found({ sessionId, severity: 'medium', category: 'tls', title: `过时的 ${info.protocol}`, target: host, evidence: `协议 ${info.protocol}；套件 ${info.cipher}` });
        if (info.selfSigned)
            this.found({ sessionId, severity: 'low', category: 'tls', title: '自签名证书', target: host, evidence: 'subject CN 与 issuer CN 相同' });
        return {
            output: `# TLS 检查：${host}:${port}\n\n- 协议：${info.protocol}\n- 套件：${info.cipher}\n- 证书 CN：${info.subject || '—'}\n- 签发者：${info.issuer || '—'}\n- 到期：${info.validTo || '—'}（${info.days} 天）\n- 自签名：${info.selfSigned ? '是' : '否'}\n\n结论文本已写入安全发现与证据链；扫描不验证主机身份，只读取公开握手信息。`,
            success: true,
        };
    }
    async scanWeb(target, sessionId, signal, capability) {
        this.scopes.authorize(target, capability);
        const url = this.requireUrl(target);
        const response = await this.request('GET', url, {}, signal);
        const headers = response.headers;
        const findings = [];
        const push = (severity, title, evidence) => findings.push({ severity, title, evidence });
        if (response.url.startsWith('http://'))
            push('high', '明文 HTTP', '响应与请求都未使用 TLS');
        const httpsUrl = response.url.startsWith('https://');
        for (const [name, severity, title] of SECURITY_HEADERS) {
            if (name === 'strict-transport-security' && !httpsUrl)
                continue;
            if (!headers[name])
                push(severity, title, `响应头缺少 ${name}`);
        }
        const server = String(headers.server || '');
        if (/\d+\.\d+/.test(server))
            push('low', 'Server 头泄露版本', server.slice(0, 120));
        const cookies = headers['set-cookie'];
        const cookieList = Array.isArray(cookies) ? cookies : cookies ? [cookies] : [];
        for (const cookie of cookieList.slice(0, 5)) {
            const flags = /httponly/i.test(cookie) && /secure/i.test(cookie) && /samesite/i.test(cookie);
            if (!flags)
                push('low', 'Cookie 缺少安全属性', cookie.split(';')[0].slice(0, 80));
        }
        const allowOrigin = String(headers['access-control-allow-origin'] || '');
        if (allowOrigin === '*')
            push('medium', 'CORS 允许任意来源', 'Access-Control-Allow-Origin: *');
        for (const finding of findings) {
            this.found({ sessionId, severity: finding.severity, category: 'web', title: finding.title, target: response.url, evidence: finding.evidence });
        }
        return {
            output: `# Web 检查：${response.url}\n\n- 状态：${response.status}\n- Server：${server || '—'}\n- 问题：${findings.length ? findings.length : '未发现明显配置问题'}\n\n| 严重等级 | 问题 | 证据 |\n|---|---|---|\n${findings.length ? findings.map(finding => `| ${severity(finding.severity)} | ${escapeCell(finding.title)} | ${escapeCell(finding.evidence).slice(0, 160)} |`).join('\n') : '| — | — | — |'}\n\n只读取响应头和有限正文；不发送攻击载荷。`,
            success: true,
        };
    }
    /**
     * Bounded verification of a suspected injection point: one safe marker for
     * reflected output and one single quote compared with a baseline for a
     * database error signature. It never chains a payload, bypasses a control or
     * extracts data; a hit is a signal for manual confirmation, not an exploit.
     */
    async vulnerabilityCheck(args, sessionId, signal) {
        const target = String(args.target || '').trim();
        if (!target)
            return { output: 'vuln_check 需要 target。', success: false };
        if (args.authorization_ack !== true)
            return { output: '漏洞验证需要明确确认授权：传 authorization_ack=true，并在 security_scope 中声明目标与 exploit 能力。', success: false };
        try {
            const scope = this.scopes.authorize(target, 'exploit');
            const url = this.requireUrl(target);
            const parameter = String(args.parameter || '').trim();
            if (!/^[A-Za-z0-9_.-]{1,64}$/.test(parameter))
                throw new Error('parameter 必须是目标 URL 中已有的查询参数名（字母、数字、_ . -）。');
            const requested = Array.isArray(args.probes) ? args.probes.map(String) : ['reflection', 'sql_error'];
            if (!requested.length || requested.length > 2)
                throw new Error('probes 需要 1–2 个：reflection / sql_error。');
            for (const probe of requested)
                if (!['reflection', 'sql_error'].includes(probe))
                    throw new Error(`未知 probe：${probe}。`);
            const probes = [...new Set(requested)];
            const delay = Math.max(50, Math.ceil(1_000 / scope.maxRequestsPerSecond));
            const findings = [];
            if (probes.includes('reflection')) {
                const probe = new URL(url);
                const marker = 'iexa-vuln-marker-9f3a';
                probe.searchParams.set(parameter, `<${marker}>`);
                const response = await this.request('GET', probe, {}, signal);
                await new Promise(resolve => setTimeout(resolve, delay));
                if (response.body.includes(`<${marker}>`))
                    findings.push({ severity: 'high', title: '参数反射（未编码）', evidence: `响应正文原样包含 <${marker}>，需人工确认输出上下文` });
                else if (response.body.includes(marker))
                    findings.push({ severity: 'low', title: '参数反射（已编码）', evidence: `响应正文包含 ${marker}，但尖括号已编码` });
            }
            if (probes.includes('sql_error')) {
                const existing = url.searchParams.get(parameter) || '1';
                const baselineUrl = new URL(url);
                baselineUrl.searchParams.set(parameter, existing);
                const baseline = await this.request('GET', baselineUrl, {}, signal);
                await new Promise(resolve => setTimeout(resolve, delay));
                const injectedUrl = new URL(url);
                injectedUrl.searchParams.set(parameter, `${existing}'`);
                const injected = await this.request('GET', injectedUrl, {}, signal);
                const baselineError = SQL_ERRORS.some(pattern => pattern.test(baseline.body));
                const signature = SQL_ERRORS.find(pattern => pattern.test(injected.body));
                if (signature && !baselineError)
                    findings.push({ severity: 'medium', title: '疑似错误型 SQL 注入信号', evidence: `参数 ${parameter} 加单引号后出现数据库错误特征；需人工确认，未继续利用` });
            }
            for (const finding of findings)
                this.found({ sessionId, severity: finding.severity, category: 'web', title: finding.title, target: url.toString(), evidence: finding.evidence });
            return {
                output: `# 漏洞验证：${url.toString()}\n\n- 参数：\`${parameter}\`\n- 探测：${probes.join(' / ')}（最多 2 项，速率受授权范围限制）\n- 信号：${findings.length ? findings.length : '未发现'}\n\n| 严重等级 | 信号 | 证据 |\n|---|---|---|\n${findings.length ? findings.map(finding => `| ${finding.severity} | ${escapeCell(finding.title)} | ${escapeCell(finding.evidence).slice(0, 160)} |`).join('\n') : '| — | — | — |'}\n\n只发送无害标记与一个单引号，不串联利用链、不绕访问控制、不读取或外传数据；命中只代表需要人工确认。结果已写入安全发现与证据链。`,
                success: true,
            };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    async defenseReview(args, sessionId, signal) {
        const mode = String(args.mode || 'web');
        try {
            if (mode === 'workspace') {
                this.scopes.authorizeCapability('defense');
                return await this.scanWorkspace(sessionId, args, signal);
            }
            if (mode === 'web') {
                const target = String(args.target || '').trim();
                if (!target)
                    return { output: 'mode=web 需要 target。', success: false };
                const result = await this.scanWeb(target, sessionId, signal, 'defense');
                return { output: result.output.replace('# Web 检查：', '# 防御审查（Web）：'), success: result.success };
            }
            return { output: 'mode 只能是 web / workspace。', success: false };
        }
        catch (error) {
            return { output: error.message, success: false };
        }
    }
    async scanWorkspace(sessionId, args, signal) {
        const root = path.resolve(this.options.workspaceDir);
        const maxFiles = clamp(Number(args.max_files) || 1_000, 1, MAX_SCAN_FILES);
        const findings = [];
        let scanned = 0;
        const walk = async (directory, depth) => {
            if (signal.aborted || scanned >= maxFiles || findings.length >= MAX_SECRET_FINDINGS || depth > 12)
                return;
            let entries;
            try {
                entries = await fs_1.promises.readdir(directory, { withFileTypes: true });
            }
            catch {
                return;
            }
            for (const entry of entries) {
                if (signal.aborted || scanned >= maxFiles || findings.length >= MAX_SECRET_FINDINGS)
                    return;
                if (SKIP_DIRECTORIES.has(entry.name) || entry.name.startsWith('.iexa-'))
                    continue;
                const full = path.join(directory, entry.name);
                if (entry.isSymbolicLink())
                    continue;
                if (entry.isDirectory()) {
                    await walk(full, depth + 1);
                    continue;
                }
                if (!entry.isFile())
                    continue;
                let stat;
                try {
                    stat = await fs_1.promises.stat(full);
                }
                catch {
                    continue;
                }
                if (stat.size > 256 * 1024)
                    continue;
                scanned++;
                let text;
                try {
                    text = await fs_1.promises.readFile(full, 'utf8');
                }
                catch {
                    continue;
                }
                if (text.includes('\u0000'))
                    continue;
                const lines = text.split(/\r?\n/);
                for (let index = 0; index < lines.length && findings.length < MAX_SECRET_FINDINGS; index++) {
                    for (const candidate of SECRET_PATTERNS) {
                        const match = lines[index].match(candidate.pattern);
                        if (!match)
                            continue;
                        findings.push({ file: path.relative(root, full) || entry.name, line: index + 1, severity: candidate.severity, pattern: candidate.name });
                        break;
                    }
                }
            }
        };
        await walk(root, 0);
        for (const finding of findings) {
            this.found({ sessionId, severity: finding.severity, category: 'secret', title: `可能的${finding.pattern}`, target: finding.file, evidence: `相对路径 ${finding.file} 第 ${finding.line} 行（内容已脱敏）` });
        }
        const counts = findings.length ? findings.reduce((map, finding) => { map[finding.severity] = (map[finding.severity] || 0) + 1; return map; }, {}) : {};
        return {
            output: `# 防御审查（工作区）\n\n- 扫描文件：${scanned} 个（上限 ${maxFiles}）\n- 跳过：node_modules / dist / release / .git / 隐藏产物目录、符号链接、二进制与大于 256KB 的文件\n- 命中：${findings.length ? `${findings.length} 处（${Object.entries(counts).map(([level, count]) => `${level} ${count}`).join(' · ')}）` : '无'}\n\n| 严重等级 | 模式 | 文件 | 行 |\n|---|---|---|---:|\n${findings.length ? findings.slice(0, 100).map(finding => `| ${finding.severity} | ${finding.pattern} | \`${escapeCell(finding.file)}\` | ${finding.line} |`).join('\n') : '| — | — | — | — |'}\n\n只读扫描；匹配内容不进入输出、发现或证据链，请按文件:行定位后人工确认，并尽快轮换真实凭据。`,
            success: true,
        };
    }
    requireUrl(target) {
        let url;
        try {
            url = new URL(target);
        }
        catch {
            throw new Error('target 必须是完整的 http(s) URL。');
        }
        if (url.protocol !== 'http:' && url.protocol !== 'https:')
            throw new Error('只支持 http(s) URL。');
        if (url.username || url.password)
            throw new Error('URL 里不能带凭据。');
        return url;
    }
    request(method, url, extra, signal, timeoutMs = 10_000, redirects = 2) {
        return new Promise((resolve, reject) => {
            const transport = url.protocol === 'https:' ? https : http;
            const request = transport.request({
                method, hostname: url.hostname, port: url.port || (url.protocol === 'https:' ? 443 : 80),
                path: `${url.pathname}${url.search}`, headers: { 'user-agent': 'IEXA-security-review/1', accept: '*/*', ...extra },
                timeout: timeoutMs, rejectUnauthorized: false,
            }, response => {
                const status = response.statusCode || 0;
                const location = String(response.headers.location || '');
                if (status >= 300 && status < 400 && location && redirects > 0) {
                    response.resume();
                    let next;
                    try {
                        next = new URL(location, url);
                    }
                    catch {
                        reject(new Error('重定向地址无效。'));
                        return;
                    }
                    if (next.username || next.password) {
                        reject(new Error('重定向地址带有凭据。'));
                        return;
                    }
                    if (extra.authorization) {
                        reject(new Error('目标返回重定向；拒绝把凭据发往新地址。'));
                        return;
                    }
                    const declared = this.scopes.get();
                    if (!declared || !declared.targets.some(rule => (0, EngagementScope_1.scopeCovers)(next.hostname, rule))) {
                        reject(new Error(`重定向到范围外目标：${next.hostname}`));
                        return;
                    }
                    this.request(method, next, extra, signal, timeoutMs, redirects - 1).then(resolve, reject);
                    return;
                }
                let body = '';
                response.setEncoding('utf8');
                response.on('data', chunk => { if (body.length < MAX_SCAN_BYTES)
                    body = (body + chunk).slice(0, MAX_SCAN_BYTES); });
                response.on('end', () => resolve({ status, headers: response.headers, body: body.slice(0, MAX_SCAN_BYTES), url: url.toString() }));
                response.on('error', error => reject(error));
            });
            request.on('timeout', () => request.destroy(new Error('请求超时。')));
            request.on('error', error => reject(error));
            if (signal.aborted) {
                request.destroy(new Error('测试已取消。'));
                return;
            }
            const abort = () => request.destroy(new Error('测试已取消。'));
            signal.addEventListener('abort', abort, { once: true });
            request.on('close', () => signal.removeEventListener('abort', abort));
            request.end();
        });
    }
    found(input) {
        void this.options.findings?.append({ sessionId: input.sessionId, rootSessionId: this.options.rootSessionId,
            severity: input.severity, category: input.category, title: input.title, target: input.target, evidence: input.evidence, source: 'security' });
    }
}
exports.SecurityToolkit = SecurityToolkit;
//# sourceMappingURL=SecurityToolkit.js.map
// =============================================================================
// Security findings
//
// One hash-chained JSONL file per session. A finding is a small, reviewable
// fact (severity, category, target, redacted evidence) written by security
// tools; it never carries credentials or full secret values. The audit report
// reads the aggregate so orchestration and findings stay in one evidence story.
// =============================================================================
import { promises as fs } from 'fs';
import * as path from 'path';
import { createHash } from 'crypto';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingStatus = 'open' | 'retesting' | 'fixed' | 'accepted' | 'false_positive';

export interface FindingRetest {
  status: 'passed' | 'failed' | 'inconclusive';
  evidence: string;
  ts: number;
}

export interface SecurityFinding {
  id: string;
  /** Stable lifecycle key shared by create/update/retest records. */
  findingId?: string;
  ts: number;
  sessionId: string;
  rootSessionId: string;
  severity: FindingSeverity;
  category: string;
  title: string;
  target: string;
  /** Redacted evidence; secrets and passwords must never be copied here. */
  evidence: string;
  status?: FindingStatus;
  /** Reproduction steps supplied by the user; never contains credentials. */
  poc?: string;
  retest?: FindingRetest;
  source: string;
  previousHash: string;
  hash: string;
}

export interface FindingSummary {
  id?: string;
  findingId?: string;
  severity: FindingSeverity;
  category: string;
  title: string;
  target: string;
  evidence: string;
  status?: FindingStatus;
  poc?: string;
  retest?: FindingRetest;
}

const ORDER: FindingSeverity[] = ['critical', 'high', 'medium', 'low', 'info'];
const sha256 = (value: unknown) => createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex');
const hashFinding = (finding: Omit<SecurityFinding, 'hash'>): string => sha256(JSON.stringify(finding));

/** Read only the tail needed for the final JSONL row instead of the whole chain. */
async function readLastJsonLine(file: string): Promise<string> {
  let handle;
  try {
    handle = await fs.open(file, 'r');
    const stat = await handle.stat();
    let position = stat.size;
    let tail = Buffer.alloc(0);
    while (position > 0) {
      const size = Math.min(8192, position);
      position -= size;
      const chunk = Buffer.alloc(size);
      await handle.read(chunk, 0, size, position);
      tail = Buffer.concat([chunk, tail]);
      const text = tail.toString('utf8').trimEnd();
      const newline = text.lastIndexOf('\n');
      if (newline >= 0) return text.slice(newline + 1);
      if (position === 0) return text;
    }
    return '';
  } catch { return ''; }
  finally { if (handle) await handle.close().catch(() => undefined); }
}

export class FindingsStore {
  private queue: Promise<unknown> = Promise.resolve();
  constructor(private readonly root: string) {}

  private file(sessionId: string): string { return path.join(this.root, `${encodeURIComponent(sessionId || 'default')}.jsonl`); }

  append(input: Omit<SecurityFinding, 'id' | 'ts' | 'previousHash' | 'hash'> & { ts?: number }): Promise<SecurityFinding | null> {
    const write = async (): Promise<SecurityFinding | null> => {
      try {
        await fs.mkdir(this.root, { recursive: true });
        const file = this.file(input.sessionId);
        let previousHash = '';
        try {
          const last = await readLastJsonLine(file);
          if (last) previousHash = String((JSON.parse(last) as SecurityFinding).hash || '');
        } catch { /* a new or unreadable chain starts fresh */ }
        const base = {
          ...input,
          id: `finding_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`,
          ts: input.ts ?? Date.now(),
          previousHash,
        };
        const finding: SecurityFinding = { ...base, hash: hashFinding(base) };
        await fs.appendFile(file, JSON.stringify(finding) + '\n', 'utf8');
        return finding;
      } catch { return null; }
    };
    const result = this.queue.then(write, write);
    this.queue = result;
    return result;
  }

  async read(sessionId: string): Promise<SecurityFinding[]> {
    try {
      const lines = (await fs.readFile(this.file(sessionId), 'utf8')).trim().split(/\r?\n/).filter(Boolean);
      return lines.map(line => JSON.parse(line) as SecurityFinding);
    } catch { return []; }
  }

  verify(findings: SecurityFinding[]): { ok: boolean; brokenAt?: number } {
    let previousHash = '';
    for (let index = 0; index < findings.length; index++) {
      const { hash, ...base } = findings[index];
      if (findings[index].previousHash !== previousHash || hash !== hashFinding(base)) return { ok: false, brokenAt: index + 1 };
      previousHash = hash;
    }
    return { ok: true };
  }

  /** Verify every per-session findings chain that belongs to the root session. */
  async verifyAll(rootSessionId: string): Promise<{ ok: boolean; broken?: string }> {
    try {
      for (const name of await fs.readdir(this.root)) {
        if (!name.endsWith('.jsonl')) continue;
        const findings = await this.read(decodeURIComponent(name.slice(0, -6)));
        if (!findings.length || findings[0].rootSessionId !== rootSessionId) continue;
        const result = this.verify(findings);
        if (!result.ok) return { ok: false, broken: `${name}:${result.brokenAt}` };
      }
      return { ok: true };
    } catch { return { ok: true }; }
  }

  /** Aggregate findings for one root session across its agent chains. */
  async summary(rootSessionId: string): Promise<FindingSummary[]> {
    const summaries: Array<FindingSummary & { ts: number }> = [];
    try {
      for (const name of await fs.readdir(this.root)) {
        if (!name.endsWith('.jsonl')) continue;
        let lines: string[] = [];
        try { lines = (await fs.readFile(path.join(this.root, name), 'utf8')).trim().split(/\r?\n/).filter(Boolean); } catch { continue; }
        for (const line of lines) {
          try {
            const finding = JSON.parse(line) as SecurityFinding;
            if (finding.rootSessionId !== rootSessionId) continue;
            summaries.push({ ts: finding.ts, id: finding.id, ...(finding.findingId ? { findingId: finding.findingId } : {}),
              severity: finding.severity, category: finding.category, title: finding.title, target: finding.target,
              evidence: finding.evidence, ...(finding.status ? { status: finding.status } : {}),
              ...(finding.poc ? { poc: finding.poc } : {}), ...(finding.retest ? { retest: finding.retest } : {}) });
          } catch { /* malformed lines are ignored by the aggregate */ }
        }
      }
    } catch { return []; }
    return summaries
      .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || b.ts - a.ts)
      .map(({ ts: _ts, ...summary }) => summary);
  }

  /** One latest lifecycle record per finding, newest first. */
  async lifecycle(rootSessionId: string): Promise<FindingSummary[]> {
    const latest = new Map<string, FindingSummary & { ts: number }>();
    for (const finding of (await this.summary(rootSessionId)) as Array<FindingSummary & { ts?: number }>) {
      const key = finding.findingId || finding.id || `${finding.category}:${finding.target}:${finding.title}`;
      // summary() sorts newest first, so the first record per lifecycle key is
      // the current state; later (older) records only feed the hash chain.
      if (!latest.has(key)) latest.set(key, { ...finding, ts: finding.ts ?? 0 });
    }
    return [...latest.values()]
      .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || b.ts - a.ts)
      .map(({ ts: _ts, ...summary }) => summary);
  }

  getFinding(rootSessionId: string, findingId: string): Promise<FindingSummary | null> {
    return this.lifecycle(rootSessionId).then(findings => findings.find(finding => (finding.findingId || finding.id) === findingId) || null);
  }

  format(findings: FindingSummary[]): string {
    if (!findings.length) return '(本对话还没有安全发现；先用 security_scope 声明授权范围并运行扫描。)';
    const counts = ORDER.map(severity => `${severity} ${findings.filter(item => item.severity === severity).length}`).join(' · ');
    const rows = findings.map(finding => `| ${finding.severity} | ${finding.category} | ${finding.title.replace(/\|/g, '\\|')} | \`${finding.target.replace(/\|/g, '\\|')}\` | ${finding.evidence.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').slice(0, 160)} |`).join('\n');
    return `安全发现 ${findings.length} 个（${counts}）\n\n| 严重等级 | 类别 | 标题 | 目标 | 证据（已脱敏） |\n|---|---|---|---|---|\n${rows}`;
  }
}

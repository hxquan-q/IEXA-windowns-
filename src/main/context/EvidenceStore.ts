import { promises as fs } from 'fs';
import * as path from 'path';
import { createHash } from 'crypto';
import type { AuditTaskPlan } from '../agent/TaskPlanStore';

export interface AuditFindingSummary { severity: string; category: string; title: string; target: string; evidence: string; }

export interface AuditAgentSummary {
  id: string; parentId: string; depth: number; status: string; nickname: string; role?: string; prompt: string; output: string;
  inputTokens: number; outputTokens: number; createdAt: number; updatedAt: number; error?: string;
}

export interface EvidenceRecord {
  ts: number; sessionId: string; rootSessionId?: string; toolCallId: string; tool: string; status: string; success: boolean;
  durationMs: number; argsSha256: string; outputSha256: string; outputChars: number;
  artifacts?: Array<{ path?: string; kind?: string; size?: number }>; previousHash: string; hash: string;
  /** Execution timeline class; absent means a tool execution. */
  kind?: 'tool' | 'task' | 'agent';
  /** Task id or agent id the event belongs to. */
  subjectId?: string;
  /** Short human label for the timeline (task title, agent nickname). */
  label?: string;
}

const sha256 = (value: unknown) => createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex');

function hashRecord(record: Omit<EvidenceRecord, 'hash'>): string {
  return sha256(JSON.stringify(record));
}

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

export class EvidenceStore {
  private queue: Promise<unknown> = Promise.resolve();
  constructor(private readonly root: string) {}
  private file(sessionId: string): string { return path.join(this.root, `${encodeURIComponent(sessionId || 'default')}.jsonl`); }

  append(input: Omit<EvidenceRecord, 'previousHash' | 'hash'>): Promise<EvidenceRecord | null> {
    const write = async (): Promise<EvidenceRecord | null> => {
      try {
        await fs.mkdir(this.root, { recursive: true });
        const file = this.file(input.sessionId);
        let previousHash = '';
        try {
          const last = await readLastJsonLine(file);
          if (last) previousHash = String((JSON.parse(last) as EvidenceRecord).hash || '');
        } catch { /* new or unreadable chain starts fresh */ }
        const base = { ...input, previousHash };
        const record: EvidenceRecord = { ...base, hash: hashRecord(base) };
        await fs.appendFile(file, JSON.stringify(record) + '\n', 'utf8');
        return record;
      } catch { return null; }
    };
    const result = this.queue.then(write, write);
    this.queue = result;
    return result;
  }

  async read(sessionId: string): Promise<EvidenceRecord[]> {
    try {
      const lines = (await fs.readFile(this.file(sessionId), 'utf8')).trim().split(/\r?\n/).filter(Boolean);
      return lines.map(line => JSON.parse(line) as EvidenceRecord);
    } catch { return []; }
  }

  async readAll(rootSessionId: string): Promise<EvidenceRecord[]> {
    try {
      const records: EvidenceRecord[] = [];
      for (const name of await fs.readdir(this.root)) {
        if (!name.endsWith('.jsonl')) continue;
        let lines: string[] = [];
        try { lines = (await fs.readFile(path.join(this.root, name), 'utf8')).trim().split(/\r?\n/).filter(Boolean); } catch { continue; }
        for (const line of lines) {
          try {
            const record = JSON.parse(line) as EvidenceRecord;
            if (record.sessionId === rootSessionId || record.rootSessionId === rootSessionId) records.push(record);
          } catch { /* malformed lines are ignored by the aggregate report; per-chain verification below catches chain state */ }
        }
      }
      return records.sort((a, b) => a.ts - b.ts);
    } catch { return []; }
  }

  verify(records: EvidenceRecord[]): { ok: boolean; brokenAt?: number } {
    let previousHash = '';
    for (let i = 0; i < records.length; i++) {
      const record = records[i];
      const { hash: _expected, ...base } = record;
      if (record.previousHash !== previousHash || record.hash !== hashRecord(base)) return { ok: false, brokenAt: i + 1 };
      previousHash = record.hash;
    }
    return { ok: true };
  }

  async report(sessionId: string, agents: AuditAgentSummary[] = [], plan?: AuditTaskPlan, findings: AuditFindingSummary[] = [], findingsVerified: { ok: boolean; broken?: string } = { ok: true }): Promise<{ path: string; recordCount: number; verified: boolean; size: number }> {
    const records = await this.readAll(sessionId);
    const chains = new Map<string, EvidenceRecord[]>();
    for (const record of records) chains.set(record.sessionId, [...(chains.get(record.sessionId) || []), record]);
    const verifications = [...chains.entries()].map(([chainSession, chainRecords]) => ({ chainSession, result: this.verify(chainRecords) }));
    const broken = verifications.find(item => !item.result.ok);
    const verified = records.length > 0 && !broken;
    const reports = path.join(path.dirname(this.root), 'reports');
    await fs.mkdir(reports, { recursive: true });
    const completed = records.filter(r => r.success).length;
    const failed = records.length - completed;
    const tools = records.filter(r => !r.kind || r.kind === 'tool');
    const tasks = records.filter(r => r.kind === 'task');
    const lifecycle = records.filter(r => r.kind === 'agent');
    const cell = (value: string): string => String(value || '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
    const rows = records.map((r, i) => {
      const subject = r.subjectId ? `\`${r.subjectId.slice(0, 8)}\`${r.label ? ` · ${cell(r.label).slice(0, 48)}` : ''}` : '—';
      return `| ${i + 1} | ${new Date(r.ts).toISOString()} | ${r.kind || 'tool'} | \`${r.sessionId.slice(0, 8)}\` | ${cell(r.tool)} | ${subject} | ${r.status} | ${r.durationMs}ms | \`${r.outputSha256.slice(0, 16)}\` |`;
    }).join('\n');
    const toolStats = new Map<string, { count: number; failed: number; durationMs: number }>();
    for (const record of tools) {
      const stat = toolStats.get(record.tool) || { count: 0, failed: 0, durationMs: 0 };
      stat.count++; if (!record.success) stat.failed++; stat.durationMs += record.durationMs; toolStats.set(record.tool, stat);
    }
    const toolRows = [...toolStats.entries()].sort((a, b) => b[1].count - a[1].count).map(([tool, stat]) => `| ${cell(tool)} | ${stat.count} | ${stat.failed} | ${stat.durationMs}ms |`).join('\n');
    const toolSection = tools.length ? `\n## Tool execution summary\n\n| Tool | Executions | Failed/cancelled/denied | Total duration |\n|---|---:|---:|---:|\n${toolRows}\n` : '';
    const agentRows = agents.map(agent => `| \`${agent.id.slice(0, 8)}\` | ${agent.depth} | ${agent.nickname.replace(/\|/g, '\\|')} | ${agent.role || 'general'} | ${agent.status} | ${agent.inputTokens}/${agent.outputTokens} | \`${sha256(agent.prompt).slice(0, 16)}\` | \`${sha256(agent.output || '').slice(0, 16)}\` |`).join('\n');
    const agentSection = agents.length ? `\n## Agent task tree\n\n| Agent | Depth | Nickname | Role | Status | Tokens in/out | Prompt SHA256 prefix | Output SHA256 prefix |\n|---|---:|---|---|---|---:|---|---|\n${agentRows}\n` : '';
    const planCounts = new Map<string, number>();
    for (const task of plan?.tasks || []) planCounts.set(task.status, (planCounts.get(task.status) || 0) + 1);
    const planProgress = [...planCounts.entries()].map(([status, count]) => `${status} ${count}`).join(', ');
    const planRows = (plan?.tasks || []).map(task => `| \`${task.id}\` | ${task.status} | ${task.role} | ${task.dependsOn.map(dep => `\`${dep}\``).join(', ') || '—'} | ${task.assignedAgentId ? `\`${task.assignedAgentId.slice(0, 8)}\`` : '—'} | ${cell(task.title).slice(0, 80)}${task.note ? ` — ${cell(task.note).slice(0, 120)}` : ''} |`).join('\n');
    const planSection = plan ? `\n## Task plan\n\n- Title: ${cell(plan.title)}\n- Objective: ${cell(plan.objective || '—')}\n- Tasks: ${(plan.tasks || []).length}${planProgress ? ` (${planProgress})` : ''}\n- Bound to agents: ${(plan.tasks || []).filter(task => task.assignedAgentId).length}\n\n| Task | Status | Role | Dependencies | Agent | Title / note |\n|---|---|---|---|---|---|\n${planRows || '| — | — | — | — | — | — |'}\n` : '';
    const findingRows = findings.map(finding => `| ${cell(finding.severity)} | ${cell(finding.category)} | ${cell(finding.title).slice(0, 120)} | \`${cell(finding.target)}\` | ${cell(finding.evidence).slice(0, 160)} |`).join('\n');
    const findingSection = findings.length ? `\n## Security findings\n\n| Severity | Category | Title | Target | Evidence (redacted) |\n|---|---|---|---|---|\n${findingRows}\n` : '';
    const body = `# iExA Audit Evidence Report\n\nSession: \`${sessionId}\`\nGenerated: ${new Date().toISOString()}\n\n## Summary\n\n- Records: ${records.length}\n- Tool executions: ${tools.length}\n- Task plan events: ${tasks.length}\n- Agent lifecycle events: ${lifecycle.length}\n- Agent evidence chains: ${chains.size}\n- Delegated agents: ${agents.length}\n- Security findings: ${findings.length}${findings.length ? ` (chain ${findingsVerified.ok ? 'verified' : `broken at ${findingsVerified.broken || 'unknown'}`})` : ''}\n- Successful: ${completed}\n- Failed/cancelled/denied: ${failed}\n- Hash chains: ${verified ? 'verified' : broken ? `broken in chain ${broken.chainSession.slice(0, 8)} at record ${broken.result.brokenAt}` : 'no records'}\n${planSection}${findingSection}${agentSection}${toolSection}\n## Execution timeline\n\n| # | Time (UTC) | Kind | Actor | Event | Subject | Status | Duration | Output SHA256 prefix |\n|---:|---|---|---|---|---|---|---:|---|\n${rows || '| — | — | — | — | — | — | — | — | — |'}\n\nHashes bind the event kind, subject, tool name, status, arguments digest, output digest, duration, artifact references and previous record hash. Tool executions, task-plan transitions and agent lifecycle events share the same chain; child-agent records carry the root session id and are aggregated here, while each agent chain is verified independently. Full outputs remain in the job/artifact stores; this report is the tamper-evident timeline.\n`;
    const file = path.join(reports, `audit-${encodeURIComponent(sessionId || 'default')}-${Date.now().toString(36)}.md`);
    await fs.writeFile(file, body, 'utf8');
    const stat = await fs.stat(file);
    return { path: file, recordCount: records.length, verified, size: stat.size };
  }
}

export function evidenceDigest(value: unknown): string { return sha256(value); }

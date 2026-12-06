// =============================================================================
// Persistent task plan
//
// One dependency-aware plan per root session. The plan is the durable version
// of todo_write: tasks survive compaction and restarts, a running task is
// marked interrupted on load instead of being replayed, and child agents are
// bound to concrete task ids so their work is attributable in the audit chain.
//
// Mutations are synchronous because they are low-frequency (planning, task
// transitions) and because binding must happen inside SubAgentManager.spawn
// before the child starts. JsonStore keeps an atomic last-known-good backup.
// =============================================================================
import * as path from 'path';
import { createHash } from 'crypto';
import { JsonStore } from '../persistence/JsonStore';
import { SUB_AGENT_ROLES, isSubAgentRole } from './SubAgentRoles';

export type TaskPlanStatus =
  | 'pending'      // waiting for dependencies
  | 'ready'        // dependencies completed, available to assign
  | 'in_progress'  // being worked on (assigned or by the parent)
  | 'interrupted'  // was in progress when the process restarted
  | 'blocked'      // needs a decision (for example: child finished, verify it)
  | 'completed'
  | 'failed'
  | 'cancelled';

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

const STATUSES: TaskPlanStatus[] = ['pending', 'ready', 'in_progress', 'interrupted', 'blocked', 'completed', 'failed', 'cancelled'];
const TERMINAL = new Set<TaskPlanStatus>(['completed', 'failed', 'cancelled']);
const MAX_TASKS = 64;
const MAX_DEPS = 24;
const MAX_TITLE = 200;
const MAX_OBJECTIVE = 8000;
const MAX_NOTE = 2000;
const ID = /^[a-z0-9][a-z0-9_-]{0,39}$/;

const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value));

function hasCycle(tasks: Array<{ id: string; dependsOn: string[] }>): boolean {
  const graph = new Map(tasks.map(task => [task.id, task.dependsOn]));
  const state = new Map<string, 1 | 2>();
  const visit = (id: string): boolean => {
    const current = state.get(id);
    if (current === 1) return true;
    if (current === 2) return false;
    state.set(id, 1);
    for (const dependency of graph.get(id) || []) if (visit(dependency)) return true;
    state.set(id, 2);
    return false;
  };
  return tasks.some(task => visit(task.id));
}

function assertTaskInput(raw: unknown, index: number): Record<string, unknown> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(`第 ${index + 1} 个任务格式无效。`);
  return raw as Record<string, unknown>;
}

function inputString(raw: Record<string, unknown>, keys: string[]): string | undefined {
  for (const key of keys) if (raw[key] !== undefined) return raw[key] === null ? '' : String(raw[key]);
  return undefined;
}

export class TaskPlanStore {
  private plan: TaskPlan | null;
  private readonly store: JsonStore<TaskPlan | null>;
  private readonly now: () => number;
  private readonly maxTasks: number;
  private listener?: (change: TaskPlanChange) => void;

  constructor(private readonly options: TaskPlanOptions) {
    this.now = options.now ?? Date.now;
    this.maxTasks = Math.min(Math.max(1, options.maxTasks ?? MAX_TASKS), 256);
    this.listener = options.onChange;
    this.store = new JsonStore<TaskPlan | null>(TaskPlanStore.storePath(options.directory, options.rootSessionId), () => null);
    const loaded = this.store.loadSync();
    this.plan = loaded === null || loaded === undefined ? null : TaskPlanStore.validate(copy(loaded), options.rootSessionId, this.maxTasks);
  }

  static storePath(directory: string, rootSessionId: string): string {
    return path.join(directory, createHash('sha256').update(rootSessionId).digest('hex') + '.json');
  }

  /** Read a plan without creating a store; null when the session never had one. */
  static read(directory: string, rootSessionId: string, maxTasks = MAX_TASKS): TaskPlan | null {
    const store = new JsonStore<TaskPlan | null>(TaskPlanStore.storePath(directory, rootSessionId), () => null);
    const loaded = store.loadSync();
    if (loaded === null || loaded === undefined) return null;
    return TaskPlanStore.validate(copy(loaded), rootSessionId, Math.min(Math.max(1, maxTasks), 256));
  }

  private static validate(plan: TaskPlan, rootSessionId: string, maxTasks: number): TaskPlan {
    const invalid = (reason: string): never => { throw new Error(`任务计划存档结构异常（${reason}），原文件已保留。`); };
    if (!plan || typeof plan !== 'object' || Array.isArray(plan)) return invalid('根节点');
    if (plan.version !== 1 || plan.rootSessionId !== rootSessionId) return invalid('版本或会话');
    if (!Number.isSafeInteger(plan.revision) || plan.revision < 0) return invalid('revision');
    if (typeof plan.title !== 'string' || plan.title.length > MAX_TITLE) return invalid('计划标题');
    if (typeof plan.objective !== 'string' || plan.objective.length > MAX_OBJECTIVE) return invalid('计划目标');
    if (!Number.isFinite(plan.createdAt) || !Number.isFinite(plan.updatedAt)) return invalid('计划时间');
    if (!Array.isArray(plan.tasks) || plan.tasks.length > maxTasks) return invalid('任务数量');
    const ids = new Set<string>();
    for (const task of plan.tasks) {
      if (!task || typeof task !== 'object' || Array.isArray(task)) return invalid('任务项');
      if (typeof task.id !== 'string' || !ID.test(task.id) || ids.has(task.id)) return invalid('任务 id');
      ids.add(task.id);
      if (typeof task.title !== 'string' || !task.title.trim() || task.title.length > MAX_TITLE) return invalid('任务标题');
      if (typeof task.objective !== 'string' || task.objective.length > MAX_OBJECTIVE) return invalid('任务目标');
      if (!isSubAgentRole(task.role)) return invalid('角色');
      if (!STATUSES.includes(task.status)) return invalid('状态');
      if (!Array.isArray(task.dependsOn) || task.dependsOn.length > MAX_DEPS || task.dependsOn.some(dep => typeof dep !== 'string')) return invalid('依赖');
      if (!Number.isFinite(task.createdAt) || !Number.isFinite(task.updatedAt)) return invalid('任务时间');
      if (task.assignedAgentId !== undefined && typeof task.assignedAgentId !== 'string') return invalid('子代理');
      if (task.note !== undefined && (typeof task.note !== 'string' || task.note.length > MAX_NOTE)) return invalid('备注');
      if (task.startedAt !== undefined && !Number.isFinite(task.startedAt)) return invalid('开始时间');
      if (task.finishedAt !== undefined && !Number.isFinite(task.finishedAt)) return invalid('结束时间');
    }
    for (const task of plan.tasks) {
      const seen = new Set<string>();
      for (const dependency of task.dependsOn) {
        if (dependency === task.id || !ids.has(dependency) || seen.has(dependency)) return invalid('依赖引用');
        seen.add(dependency);
      }
    }
    if (hasCycle(plan.tasks)) return invalid('依赖环');
    return plan;
  }

  setOnChange(listener: (change: TaskPlanChange) => void): void { this.listener = listener; }

  get(): TaskPlan | null { return this.plan ? copy(this.plan) : null; }

  find(id: string): TaskPlanItem | undefined {
    const task = this.plan?.tasks.find(item => item.id === id);
    return task ? copy(task) : undefined;
  }

  /** Task + dependency context a child needs before starting; null if unknown. */
  taskForAgent(id: string): TaskAssignment | null {
    const task = this.plan?.tasks.find(item => item.id === id);
    if (!task) return null;
    const byId = new Map(this.plan!.tasks.map(item => [item.id, item]));
    return {
      id: task.id, title: task.title, objective: task.objective, role: task.role, status: task.status,
      dependencyNotes: task.dependsOn.map(dep => {
        const dependency = byId.get(dep)!;
        return `${dependency.id} · ${dependency.title}${dependency.note ? ` — ${dependency.note}` : ' — completed'}`;
      }),
    };
  }

  create(input: Record<string, unknown>, actor: string): TaskPlan {
    if (this.plan && this.plan.tasks.length && input.replace !== true) {
      throw new Error('已有任务计划；用 action=add 追加任务，确需重建时传 replace=true。');
    }
    const now = this.now();
    const title = String(input.title || '').trim().slice(0, MAX_TITLE) || '任务计划';
    const objective = String(input.objective || '').trim();
    if (objective.length > MAX_OBJECTIVE) throw new Error(`计划目标不能超过 ${MAX_OBJECTIVE} 字符。`);
    const draft: TaskPlan = {
      version: 1, rootSessionId: this.options.rootSessionId, title, objective,
      createdAt: this.plan?.createdAt ?? now, updatedAt: now, revision: (this.plan?.revision ?? 0) + 1, tasks: [],
    };
    this.appendTasks(draft, input.tasks, actor, now);
    this.refresh(draft, now);
    this.commit(draft, 'create', actor, draft.tasks);
    return copy(draft);
  }

  add(input: Record<string, unknown>, actor: string): TaskPlan {
    const current = this.plan;
    if (!current) throw new Error('还没有任务计划；先用 action=create 建立。');
    const draft = copy(current);
    const now = this.now();
    const added = this.appendTasks(draft, input.tasks, actor, now);
    if (!added.length) throw new Error('tasks 至少要包含一个任务。');
    this.refresh(draft, now);
    draft.revision = current.revision + 1;
    draft.updatedAt = now;
    this.commit(draft, 'add', actor, added);
    return copy(draft);
  }

  update(id: string, patch: Record<string, unknown>, actor: string): TaskPlanItem {
    return this.mutate(id, actor, 'update', (draft, task) => {
      if (patch.title !== undefined) {
        const title = String(patch.title).trim();
        if (!title || title.length > MAX_TITLE) throw new Error(`任务标题必须为 1–${MAX_TITLE} 字符。`);
        task.title = title;
      }
      if (patch.objective !== undefined) {
        const objective = String(patch.objective).trim();
        if (objective.length > MAX_OBJECTIVE) throw new Error(`任务目标不能超过 ${MAX_OBJECTIVE} 字符。`);
        task.objective = objective;
      }
      if (patch.role !== undefined) {
        const role = String(patch.role);
        if (!isSubAgentRole(role)) throw new Error(`未知子代理角色：${role}。可用：${SUB_AGENT_ROLES.join(', ')}。`);
        task.role = role;
      }
      if (patch.note !== undefined) {
        const note = String(patch.note).trim();
        if (note.length > MAX_NOTE) throw new Error(`备注不能超过 ${MAX_NOTE} 字符。`);
        task.note = note;
      }
      if (patch.status !== undefined) this.transition(draft, task, String(patch.status), actor);
      return task;
    });
  }

  resume(id: string, actor: string, note?: string): TaskPlanItem {
    return this.mutate(id, actor, 'resume', (draft, task) => {
      if (task.status === 'in_progress') throw new Error(`任务 ${task.id} 正在执行；先 close_agent 或等待结算。`);
      if (!['interrupted', 'blocked', 'failed', 'cancelled', 'pending', 'ready'].includes(task.status)) {
        throw new Error(`任务 ${task.id} 当前状态 ${task.status} 不能恢复。`);
      }
      const previous = task.status;
      const dependenciesDone = this.dependenciesDone(draft, task);
      task.status = dependenciesDone ? 'ready' : 'pending';
      delete task.assignedAgentId;
      delete task.startedAt;
      delete task.finishedAt;
      const text = note ? String(note).trim().slice(0, MAX_NOTE) : '';
      task.note = text || `已从 ${previous} 恢复；依赖${dependenciesDone ? '已完成' : '尚未完成'}，${dependenciesDone ? '可重新分配' : '等待依赖'}。`;
      return task;
    });
  }

  /** Mark interrupted tasks on load; call once after construction (root only). */
  recover(actor: string): TaskPlanItem[] {
    if (!this.plan) return [];
    const draft = copy(this.plan);
    const changed: TaskPlanItem[] = [];
    for (const task of draft.tasks) {
      if (task.status !== 'in_progress') continue;
      task.status = 'interrupted';
      task.note = '进程已重启；任务未自动重跑。核对现有证据后用 resume 恢复或重新分配。';
      task.updatedAt = this.now();
      changed.push(task);
    }
    if (!changed.length) return [];
    draft.revision = this.plan.revision + 1;
    draft.updatedAt = this.now();
    this.commit(draft, 'recover', actor, changed);
    return copy(changed);
  }

  reconcileAgents(agents: Array<{ id: string; status: string }>, actor: string): TaskPlanItem[] {
    if (!this.plan || !this.plan.tasks.some(task => task.assignedAgentId && (task.status === 'in_progress' || task.status === 'interrupted'))) return [];
    const statuses = new Map(agents.map(agent => [agent.id, agent.status]));
    const draft = copy(this.plan);
    const changed: TaskPlanItem[] = [];
    const now = this.now();
    for (const task of draft.tasks) {
      if (!task.assignedAgentId || (task.status !== 'in_progress' && task.status !== 'interrupted')) continue;
      const status = statuses.get(task.assignedAgentId);
      const dependenciesDone = this.dependenciesDone(draft, task);
      if (status === undefined) {
        task.status = dependenciesDone ? 'ready' : 'pending';
        task.note = '子代理记录不存在（可能已被清理）；任务已释放，可重新分配。';
      } else if (status === 'completed') {
        task.status = 'blocked';
        task.note = '子代理已完成；核对输出与证据后把任务标记 completed，或用 resume 重新分配。';
      } else if (['failed', 'cancelled', 'interrupted', 'closed'].includes(status)) {
        task.status = dependenciesDone ? 'ready' : 'pending';
        task.note = `子代理状态 ${status}；任务已释放，可重新分配。`;
      } else continue;
      delete task.assignedAgentId;
      if (status !== 'completed') delete task.startedAt;
      task.updatedAt = now;
      changed.push(task);
    }
    if (!changed.length) return [];
    draft.revision = this.plan.revision + 1;
    draft.updatedAt = now;
    this.commit(draft, 'reconcile', actor, changed);
    return copy(changed);
  }

  bindTask(id: string, agentId: string, actor: string): TaskPlanItem {
    return this.mutate(id, actor, 'bind', (_draft, task) => {
      if (task.status !== 'ready') throw new Error(`任务 ${task.id} 当前状态 ${task.status}，只有 ready 任务可分配给子代理。`);
      if (!agentId) throw new Error('子代理 id 不能为空。');
      task.status = 'in_progress';
      task.assignedAgentId = agentId;
      task.startedAt = this.now();
      delete task.finishedAt;
      task.note = task.note || `由子代理 ${agentId.slice(0, 8)} 执行。`;
      return task;
    });
  }

  summary(): AuditTaskPlan | null {
    if (!this.plan) return null;
    return {
      title: this.plan.title, objective: this.plan.objective,
      tasks: this.plan.tasks.map(task => ({
        id: task.id, title: task.title, status: task.status, role: task.role,
        dependsOn: [...task.dependsOn], ...(task.assignedAgentId ? { assignedAgentId: task.assignedAgentId } : {}),
        ...(task.note ? { note: task.note } : {}),
      })),
    };
  }

  format(): string {
    if (!this.plan) return '(本对话还没有任务计划；用 action=create 建立，action=add 追加。)';
    const plan = this.plan;
    const counts = new Map<TaskPlanStatus, number>();
    for (const task of plan.tasks) counts.set(task.status, (counts.get(task.status) || 0) + 1);
    const completed = counts.get('completed') || 0;
    const parts = (['in_progress', 'ready', 'interrupted', 'blocked', 'pending', 'failed', 'cancelled'] as TaskPlanStatus[])
      .filter(status => counts.get(status)).map(status => `${status} ${counts.get(status)}`);
    const lines = [
      `# 任务计划 — ${plan.title}`,
      `目标：${plan.objective || '(未填写)'}`,
      `进度：完成 ${completed}/${plan.tasks.length}${parts.length ? ` · ${parts.join(' · ')}` : ''}（revision ${plan.revision}）`,
      '',
    ];
    if (!plan.tasks.length) {
      lines.push('(还没有任务；用 action=add 添加。)');
      return lines.join('\n');
    }
    lines.push('| id | 状态 | 角色 | 依赖 | 子代理 | 标题 |', '|---|---|---|---|---|---|');
    for (const task of plan.tasks) {
      lines.push(`| \`${task.id}\` | ${task.status} | ${task.role} | ${task.dependsOn.map(dep => `\`${dep}\``).join(', ') || '—'} | ${task.assignedAgentId ? `\`${task.assignedAgentId.slice(0, 8)}\`` : '—'} | ${task.title.replace(/\|/g, '\\|')} |`);
    }
    const noted = plan.tasks.filter(task => task.note);
    if (noted.length) {
      lines.push('', '## 备注');
      for (const task of noted) lines.push(`- \`${task.id}\`：${String(task.note).replace(/\n/g, ' ')}`);
    }
    return lines.join('\n');
  }

  formatNext(limit = 3): string {
    if (!this.plan) return '(本对话还没有任务计划；用 action=create 建立。)';
    const ready = this.plan.tasks.filter(task => task.status === 'ready').slice(0, Math.min(Math.max(1, limit), 10));
    if (!ready.length) {
      const blocked = this.plan.tasks.filter(task => ['blocked', 'interrupted'].includes(task.status));
      return blocked.length
        ? `(没有 ready 任务；有 ${blocked.length} 个任务需要处理：${blocked.map(task => `\`${task.id}\` ${task.status}`).join('、')}。用 action=list 查看，或 action=resume 恢复。)`
        : '(没有 ready 任务；用 action=list 查看进度，或 action=add 添加任务。)';
    }
    const byId = new Map(this.plan.tasks.map(task => [task.id, task]));
    const lines: string[] = [`## 可分配任务（${ready.length}）`];
    for (const task of ready) {
      lines.push('', `### \`${task.id}\` · ${task.role} · ${task.title}`, task.objective || '(未填写目标)');
      if (task.dependsOn.length) lines.push(`依赖已完成：${task.dependsOn.map(dep => {
        const dependency = byId.get(dep)!;
        return `\`${dep}\`${dependency.note ? ` — ${dependency.note}` : ''}`;
      }).join('；')}`);
      lines.push(`分配方式：spawn_agent 传 task_id=${task.id}，子代理会继承该任务的角色与目标。`);
    }
    return lines.join('\n');
  }

  private appendTasks(draft: TaskPlan, raw: unknown, _actor: string, now: number): TaskPlanItem[] {
    if (raw === undefined || raw === null) return [];
    if (!Array.isArray(raw)) throw new Error('tasks 必须是数组。');
    if (raw.length > this.maxTasks - draft.tasks.length) throw new Error(`任务总数不能超过 ${this.maxTasks} 个。`);
    const reserved = new Set(draft.tasks.map(task => task.id));
    const explicit: string[] = [];
    for (let index = 0; index < raw.length; index++) {
      const item = assertTaskInput(raw[index], index)!;
      const key = inputString(item, ['key', 'id']);
      if (key === undefined) continue;
      const id = key.trim().toLowerCase();
      if (!ID.test(id)) throw new Error(`任务 id「${key}」无效：1–40 位小写字母、数字、下划线或连字符。`);
      if (reserved.has(id)) throw new Error(`任务 id「${id}」重复。`);
      reserved.add(id);
      explicit.push(id);
    }
    const pending = raw.map((item, index) => ({ item: assertTaskInput(item, index)!, key: inputString(assertTaskInput(item, index)!, ['key', 'id']) }));
    const generated = new Set(reserved);
    let counter = 1;
    const nextId = (): string => {
      for (;;) {
        const id = `t${counter++}`;
        if (!generated.has(id)) { generated.add(id); return id; }
      }
    };
    const added: TaskPlanItem[] = [];
    for (const { item, key } of pending) {
      const id = key === undefined ? nextId() : key.trim().toLowerCase();
      const title = String(item.title || '').trim();
      if (!title) throw new Error(`任务「${id}」缺少标题。`);
      if (title.length > MAX_TITLE) throw new Error(`任务「${id}」标题不能超过 ${MAX_TITLE} 字符。`);
      const objective = item.objective === undefined ? title : String(item.objective).trim();
      if (objective.length > MAX_OBJECTIVE) throw new Error(`任务「${id}」目标不能超过 ${MAX_OBJECTIVE} 字符。`);
      const role = item.role === undefined ? 'general' : String(item.role).trim();
      if (!isSubAgentRole(role)) throw new Error(`任务「${id}」角色未知：${role}。可用：${SUB_AGENT_ROLES.join(', ')}。`);
      const dependencies = item.depends_on ?? item.dependsOn ?? [];
      if (!Array.isArray(dependencies) || dependencies.length > MAX_DEPS) throw new Error(`任务「${id}」依赖必须是 0–${MAX_DEPS} 个 id 的数组。`);
      const dependsOn = dependencies.map(dep => {
        if (typeof dep !== 'string' || !dep.trim()) throw new Error(`任务「${id}」的依赖必须是非空 id。`);
        return dep.trim().toLowerCase();
      });
      const task: TaskPlanItem = {
        id, title, objective, role, status: 'pending', dependsOn,
        createdAt: now, updatedAt: now,
      };
      draft.tasks.push(task);
      added.push(task);
    }
    // Dependencies resolve inside the resulting plan only; a typo must fail
    // here rather than silently leave a task waiting forever.
    const ids = new Set(draft.tasks.map(task => task.id));
    for (const task of added) {
      const seen = new Set<string>();
      for (const dependency of task.dependsOn) {
        if (!ids.has(dependency) || dependency === task.id || seen.has(dependency)) throw new Error(`任务「${task.id}」的依赖「${dependency}」无效或重复。`);
        seen.add(dependency);
      }
    }
    if (hasCycle(draft.tasks)) throw new Error('任务依赖形成环，请调整 depends_on。');
    return added;
  }

  private dependenciesDone(draft: TaskPlan, task: TaskPlanItem): boolean {
    const byId = new Map(draft.tasks.map(item => [item.id, item]));
    return task.dependsOn.every(dep => byId.get(dep)!.status === 'completed');
  }

  private transition(draft: TaskPlan, task: TaskPlanItem, status: string, actor: string): void {
    if (!STATUSES.includes(status as TaskPlanStatus)) throw new Error(`未知任务状态：${status}。`);
    if (status === 'interrupted') throw new Error('interrupted 只能由重启恢复产生；用 resume 恢复任务。');
    const next = status as TaskPlanStatus;
    const dependenciesDone = this.dependenciesDone(draft, task);
    if (['in_progress', 'ready', 'completed'].includes(next) && !dependenciesDone) {
      const missing = task.dependsOn.filter(dep => draft.tasks.find(item => item.id === dep)!.status !== 'completed');
      throw new Error(`任务 ${task.id} 的依赖尚未完成：${missing.map(dep => `\`${dep}\``).join('、')}。先完成任务，或把本任务设为 blocked。`);
    }
    if (next === 'in_progress' && task.status === 'completed') throw new Error(`任务 ${task.id} 已完成；如需重做，先用 resume 或 update status=ready。`);
    if (TERMINAL.has(next) || next === 'blocked') task.finishedAt = this.now();
    if (next === 'pending' || next === 'ready') delete task.finishedAt;
    if (next === 'in_progress' && !task.startedAt) task.startedAt = this.now();
    if (next === 'pending' || next === 'ready') delete task.startedAt;
    task.status = next;
    task.updatedAt = this.now();
    if (next === 'completed' || next === 'failed' || next === 'cancelled') {
      task.note = task.note || (next === 'completed' ? '已完成（未提供结果备注）。' : `已标记 ${next}。`);
    }
    void actor;
  }

  private refresh(draft: TaskPlan, now: number): TaskPlanItem[] {
    const byId = new Map(draft.tasks.map(task => [task.id, task]));
    const changed: TaskPlanItem[] = [];
    for (const task of draft.tasks) {
      if (task.status !== 'pending' && task.status !== 'ready') continue;
      const ready = task.dependsOn.every(dep => byId.get(dep)!.status === 'completed');
      const next: TaskPlanStatus = ready ? 'ready' : 'pending';
      if (next === task.status) continue;
      task.status = next;
      task.updatedAt = now;
      changed.push(task);
    }
    return changed;
  }

  private mutate(id: string, actor: string, action: TaskPlanChange['action'], fn: (draft: TaskPlan, task: TaskPlanItem) => TaskPlanItem): TaskPlanItem {
    const current = this.plan;
    if (!current) throw new Error('还没有任务计划；先用 action=create 建立。');
    const draft = copy(current);
    const task = draft.tasks.find(item => item.id === id);
    if (!task) throw new Error(`没有任务 ${id}；用 action=list 查看 id。`);
    fn(draft, task);
    const changed: TaskPlanItem[] = [task, ...this.refresh(draft, this.now())];
    draft.revision = current.revision + 1;
    draft.updatedAt = this.now();
    this.commit(draft, action, actor, changed);
    // Read the final task after readiness refresh: update to pending may have
    // been promoted to ready in the same mutation.
    return copy(draft.tasks.find(item => item.id === id)!);
  }

  private commit(draft: TaskPlan, action: TaskPlanChange['action'], actor: string, changed: TaskPlanItem[]): void {
    const previous = this.plan;
    try { this.store.saveSync(draft); }
    catch (error) { this.plan = previous; throw new Error(`任务计划保存失败：${(error as Error).message}`); }
    this.plan = draft;
    const seen = new Set<string>();
    for (const task of changed) {
      if (seen.has(task.id)) continue;
      seen.add(task.id);
      try { this.listener?.({ action, actor, task: copy(task) }); } catch { /* a listener must not undo a saved plan */ }
    }
  }
}

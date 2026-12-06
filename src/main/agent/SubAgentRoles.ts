// =============================================================================
// Sub-agent role templates
//
// A role is a bounded operating instruction for one child agent. It is kept in
// its own module because both the sub-agent manager and the persistent task
// plan validate against the same list: a plan must never reference a role the
// runtime cannot actually spawn.
// =============================================================================

export const SUB_AGENT_ROLES = ['general', 'planner', 'recon', 'auditor', 'implementer', 'verifier', 'reporter'] as const;
export type SubAgentRole = (typeof SUB_AGENT_ROLES)[number];

export const ROLE_INSTRUCTIONS: Record<string, string> = {
  general: '',
  planner: 'Role: planner. Decompose the parent goal into bounded, dependent tasks with explicit completion criteria and a suggested role for each. Do not edit files or execute the plan yourself; return task ids, titles, objectives, dependencies and verified facts.',
  recon: 'Role: reconnaissance. Map the workspace, dependencies, entry points and risks. Prefer read-only inspection; do not edit files or start long-running services unless the parent explicitly requires it. Return concise facts with file paths.',
  auditor: 'Role: defensive auditor. Review correctness, security posture, data exposure and unsafe defaults. Do not exploit vulnerabilities or exfiltrate data. Return findings ordered by severity with evidence locations.',
  implementer: 'Role: implementer. Make the smallest bounded change assigned by the parent, keep edits disjoint from other agents, run focused verification when possible, and report exact files changed plus remaining risk.',
  verifier: 'Role: verifier. Independently check an existing claim or change against evidence: rerun focused checks, inspect the actual output, and report confirmed/failed with the exact commands. Do not modify the implementation.',
  reporter: 'Role: reporter. Synthesize available evidence into a concise report. Do not start new work or mutate the workspace; distinguish verified facts from inference.',
};

export function isSubAgentRole(value: unknown): value is SubAgentRole {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(ROLE_INSTRUCTIONS, value);
}

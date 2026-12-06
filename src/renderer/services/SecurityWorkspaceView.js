// =============================================================================
// Security workspace view
//
// Reads the native security overview (scope, graph, coverage, findings, traffic,
// task plan, timeline, health, pool, approvals) and writes through the same
// guarded routes the agent uses. Values are rendered with textContent: finding
// titles, PoC and traffic are untrusted, so never innerHTML.
// =============================================================================
(function () {
  const api = window.IexaApi;
  let sessionId = '';
  let overview = null;
  let bound = false;

  const $ = id => document.getElementById(id);
  function node(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined && text !== null) element.textContent = String(text);
    return element;
  }
  function message(text, error = false) {
    const banner = $('securityBanner');
    if (!banner) return;
    banner.textContent = text || '';
    banner.classList.toggle('is-error', error);
    banner.hidden = !text;
  }
  function empty(target, text) {
    target.textContent = '';
    target.appendChild(node('div', 'security-empty', text));
  }
  function severity(level) {
    return node('span', `security-badge is-${level || 'info'}`, level || 'info');
  }
  function table(target, headers, rows) {
    target.textContent = '';
    if (!rows.length) { empty(target, '没有记录。'); return; }
    const tableElement = node('table', 'security-table');
    const head = node('thead');
    const headRow = node('tr');
    headers.forEach(header => headRow.appendChild(node('th', '', header)));
    head.appendChild(headRow);
    const body = node('tbody');
    rows.forEach(cells => {
      const row = node('tr');
      cells.forEach(cell => {
        const column = node('td');
        if (cell instanceof Node) column.appendChild(cell);
        else column.textContent = cell === undefined || cell === null ? '—' : String(cell);
        row.appendChild(column);
      });
      body.appendChild(row);
    });
    tableElement.appendChild(head);
    tableElement.appendChild(body);
    target.appendChild(tableElement);
  }
  function stat(label, value) {
    const box = node('div', 'security-stat');
    box.appendChild(node('b', '', value));
    box.appendChild(node('span', '', label));
    return box;
  }

  function renderScope(scope) {
    const company = $('securityCompany');
    const statement = $('securityStatement');
    const targets = $('securityTargets');
    if (!scope) {
      company.value = overview.company || '';
      statement.value = '';
      targets.value = '';
      Array.from($('securityCapabilities').options).forEach(option => { option.selected = option.value === 'scan' || option.value === 'web' || option.value === 'defense'; });
      $('securityScopeState').textContent = '尚未声明授权范围；主动工具会拒绝执行。先填写授权说明与目标。';
      return;
    }
    company.value = overview.company || '';
    statement.value = scope.statement || '';
    targets.value = (scope.targets || []).join('\n');
    const capabilities = Array.isArray(scope.capabilities) ? scope.capabilities : [];
    Array.from($('securityCapabilities').options).forEach(option => { option.selected = capabilities.includes(option.value); });
    const lines = [
      `公司：${overview.company || '未设置'}`,
      `授权说明：${scope.statement}`,
      `目标：${scope.targets.join('、') || '—'}`,
      `能力：${capabilities.join(' / ') || '—'}`,
      `速率：${scope.maxRequestsPerSecond} 请求/秒`,
      `到期：${new Date(scope.expiresAt).toISOString().slice(0, 19).replace('T', ' ')}`,
    ];
    $('securityScopeState').textContent = lines.join('\n');
  }

  function renderCoverage(coverage) {
    const stats = $('securityCoverageStats');
    stats.textContent = '';
    stats.appendChild(stat('资产', coverage.assets));
    stats.appendChild(stat('已覆盖', coverage.tested));
    stats.appendChild(stat('覆盖率', `${coverage.percent}%`));
    stats.appendChild(stat('有发现', coverage.withFindings));
    table($('securityCoverageTable'), ['公司', '资产', '已覆盖', '覆盖率'],
      (coverage.byCompany || []).map(group => [group.company || '(未归属)', group.assets, group.tested, `${group.percent}%`]));
  }

  function renderFindings(findings) {
    table($('securityFindingsTable'), ['ID', '严重', '状态', '复测', '标题', '目标'],
      (findings || []).map(finding => [
        finding.findingId || finding.id || '—',
        severity(finding.severity),
        finding.status || 'open',
        finding.retest ? finding.retest.status : '—',
        finding.title,
        finding.target,
      ]));
    const select = $('securityRetestFinding');
    select.textContent = '';
    (findings || []).forEach(finding => {
      const id = finding.findingId || finding.id;
      if (!id) return;
      const option = document.createElement('option');
      option.value = id;
      option.textContent = `${finding.severity} · ${finding.title}`.slice(0, 100);
      select.appendChild(option);
    });
  }

  function renderPlan(plan) {
    if (!plan || !plan.tasks || !plan.tasks.length) { empty($('securityPlan'), '还没有持久化任务计划；在对话中让主代理用 task_plan create 建立。'); return; }
    table($('securityPlan'), ['任务', '状态', '角色', '依赖', '子代理', '标题'],
      plan.tasks.map(task => [task.id, task.status, task.role, (task.dependsOn || []).join(', '), task.assignedAgentId ? task.assignedAgentId.slice(0, 8) : '—', task.title]));
  }

  function renderEvents(events) {
    table($('securityTimeline'), ['时间 (UTC)', '类型', '事件', '状态', '耗时'],
      (events || []).map(event => [
        new Date(event.ts).toISOString().slice(0, 19).replace('T', ' '),
        event.kind || 'tool',
        event.tool,
        event.status,
        `${event.durationMs}ms`,
      ]));
  }

  function renderTraffic(traffic) {
    table($('securityTraffic'), ['时间 (UTC)', '来源', '方法', '状态', 'URL'],
      (traffic || []).map(record => [
        new Date(record.ts).toISOString().slice(0, 19).replace('T', ' '),
        record.source, record.method, record.status, record.url,
      ]));
  }

  function renderHealth(health, pool, approvals) {
    const box = $('securityHealth');
    box.textContent = '';
    if (!health) { empty(box, '没有健康数据。'); return; }
    box.appendChild(stat('资产', health.assets));
    box.appendChild(stat('发现', health.findings));
    box.appendChild(stat('流量', health.traffic));
    box.appendChild(stat('运行', `${health.uptimeSeconds}s`));
    box.appendChild(stat('用量后端', health.usageBackend));
    box.appendChild(stat('代理', health.proxy && health.proxy.running ? '运行中' : '未运行'));
    box.appendChild(stat('授权范围', health.scope ? '已声明' : '未声明'));
    const details = node('div', 'security-form');
    details.appendChild(node('p', '', `代理：${health.proxy && health.proxy.address ? health.proxy.address : '—'}`));
    box.appendChild(details);
    table($('securityPool'), ['Profile', '健康', '失败'], (pool || []).map(member => [member.profileId, member.health, member.failures]));
    table($('securityApprovals'), ['审批', '工具', '到期'], (approvals || []).map(item => [item.id.slice(0, 12), item.tool || '—', new Date(item.expiresAt).toISOString().slice(0, 19).replace('T', ' ')]));
  }

  function renderReport(text) {
    const output = $('securityReportOutput');
    if (!output) return;
    output.textContent = text || '';
  }

  async function load() {
    message('');
    try {
      const sessions = await api.json('/api/sessions');
      sessionId = sessions.activeSessionId || '';
      if (!sessionId) {
        $('securityEmpty').hidden = false;
        $('securityWorkspaceBody').hidden = true;
        return;
      }
      $('securityEmpty').hidden = true;
      $('securityWorkspaceBody').hidden = false;
      overview = await api.json(`/api/security/overview?sessionId=${encodeURIComponent(sessionId)}`);
      renderScope(overview.scope);
      renderCoverage(overview.coverage);
      renderFindings(overview.findings);
      renderPlan(overview.plan);
      renderEvents(overview.events);
      renderTraffic(overview.traffic);
      renderHealth(overview.health, overview.pool, overview.approvals);
      $('securityProxyToggle').textContent = overview.health && overview.health.proxy && overview.health.proxy.running ? '停止代理' : '启动代理';
    } catch (error) {
      message(error.message || '无法读取安全工作台。', true);
    }
  }

  async function post(path, body) {
    try {
      const result = await api.json(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
      message(result.output || '完成。', result.success === false);
      return result;
    } catch (error) {
      message(error.message || '操作失败。', true);
      return null;
    }
  }

  function bind() {
    if (bound) return;
    bound = true;
    $('securityRefresh').addEventListener('click', () => void load());
    $('securitySaveScope').addEventListener('click', async () => {
      const targets = $('securityTargets').value.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
      const capabilities = Array.from($('securityCapabilities').selectedOptions).map(option => option.value);
      const result = await post('/api/security/scope', {
        sessionId, action: 'set', company: $('securityCompany').value.trim(),
        statement: $('securityStatement').value.trim(), targets, capabilities,
      });
      if (result && result.success !== false) await load();
    });
    $('securityCreateFinding').addEventListener('click', async () => {
      const result = await post('/api/security/finding', {
        sessionId, action: 'create', severity: $('securityFindingSeverity').value,
        title: $('securityFindingTitle').value.trim(), target: $('securityFindingTarget').value.trim(),
        poc: $('securityFindingPoc').value,
      });
      if (result && result.success !== false) {
        $('securityFindingTitle').value = '';
        $('securityFindingPoc').value = '';
        await load();
      }
    });
    $('securityRecordRetest').addEventListener('click', async () => {
      const result = await post('/api/security/finding', {
        sessionId, action: 'retest', finding_id: $('securityRetestFinding').value,
        result: $('securityRetestResult').value, evidence: $('securityRetestEvidence').value.trim(),
      });
      if (result && result.success !== false) { $('securityRetestEvidence').value = ''; await load(); }
    });
    $('securityProxyToggle').addEventListener('click', async () => {
      const running = overview && overview.health && overview.health.proxy && overview.health.proxy.running;
      const result = await post('/api/security/proxy', { sessionId, action: running ? 'stop' : 'start' });
      if (result) await load();
    });
    $('securityReport').addEventListener('click', async () => {
      try {
        const result = await api.json('/api/security/report', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ sessionId }) });
        renderReport(result.output || '');
        message(result.success === false ? '报告已生成但链校验未通过，请查看发现与证据。' : '渗透测试报告已生成。', result.success === false);
      } catch (error) { renderReport(error.message || ''); message(error.message || '报告生成失败。', true); }
    });
  }

  window.IexaSecurityWorkspace = {
    init: function () { bind(); return load(); },
  };
}());

(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');
  const state = { summary: null, pageSize: 100, from: 0, total: 0, rows: [], tab: 'items', req: 0, selected: null };

  const esc = (s) => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const fmtBytes = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

  function send(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function renderShell() {
    const s = state.summary;
    const m = s.meta || {};
    app.innerHTML = `
      <div class="top">
        <div class="bar">
          <div class="title">${esc(s.name)}</div>
          <div class="meta">
            <span>${m.issueCount || 0} vulnerabilities</span>
            <span>${m.criticalCount || 0} critical</span>
            <span>${m.highCount || 0} high</span>
            <span>${m.fixableCount || 0} fixable</span>
            <span>${m.packageCount || 0} packages</span>
            <span>${m.lockfileCount || 0} lockfiles</span>
            <span>${fmtBytes(s.fileSize || 0)}</span>
          </div>
          <button id="openRaw" type="button">Raw JSON</button>
        </div>
        <div class="controls">
          <input id="search" type="search" placeholder="Filter by OSV/CVE ID, package, ecosystem, lockfile, or summary..." />
          <select id="kind">
            <option value="">All Vulnerabilities</option>
            <option value="hotspot">Hotspots (CRIT/HIGH)</option>
            <option value="critical">Critical Only</option>
            <option value="high">High Only</option>
            <option value="fixable">Fixable Upgrades</option>
            <option value="unfixed">No Fix Listed</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="items" type="button">Vulnerabilities (${s.rowCount})</button>
          <button class="tab" data-tab="hotspots" type="button">Hotspots (${s.hotspotCount})</button>
          <button class="tab" data-tab="categories" type="button">Ecosystems (${s.categoryCount})</button>
          <button class="tab" data-tab="findings" type="button">Findings (${(s.findings || []).length})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="split">
        <div class="left">
          <div id="leftPane"></div>
          <div class="pager">
            <button id="prev" type="button">Previous</button>
            <span id="pageInfo" class="muted"></span>
            <button id="next" type="button">Next</button>
          </div>
        </div>
        <div id="detail" class="right"><p class="muted pad">Select a vulnerability to inspect CVE aliases, CVSS vector, fixed versions, and lockfile source.</p></div>
      </div>
    `;
    document.getElementById('openRaw').addEventListener('click', () => send({ type: 'openRaw' }));
    const runFilter = () => send({ type: 'filter', text: document.getElementById('search').value, kind: document.getElementById('kind').value, n: state.pageSize });
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    document.getElementById('search').addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    document.getElementById('kind').addEventListener('change', runFilter);
    document.getElementById('prev').addEventListener('click', () => {
      const nextFrom = Math.max(0, state.from - state.pageSize);
      send({ type: 'page', from: nextFrom, n: state.pageSize });
    });
    document.getElementById('next').addEventListener('click', () => {
      if (state.from + state.pageSize < state.total) send({ type: 'page', from: state.from + state.pageSize, n: state.pageSize });
    });
    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.tab = btn.dataset.tab;
        document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('on', b === btn));
        renderLeft();
      });
    });
    renderLeft();
  }

  function renderRows(list) {
    if (!list.length) return '<p class="muted pad">No matching vulnerabilities.</p>';
    return `<table><thead><tr><th>Badge</th><th>Advisory</th><th>Package</th><th>Ecosystem</th><th>Fixed</th><th>Summary</th></tr></thead><tbody>${
      list.map((r) => `<tr data-idx="${r.index}" class="${state.selected === r.index ? 'sel' : ''}">
        <td><span class="badge b-${esc(r.badge.toLowerCase())}">${esc(r.badge)}</span></td>
        <td class="mono">${esc(r.name)}</td>
        <td class="mono">${esc(r.packageSpec)}</td>
        <td class="mono">${esc(r.ecosystem)}</td>
        <td class="mono">${esc(r.fixedDisplay)}</td>
        <td>${esc(r.summary.slice(0, 88))}</td>
      </tr>`).join('')
    }</tbody></table>`;
  }

  function renderLeft() {
    const pane = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    if (state.tab === 'items') {
      pane.innerHTML = renderRows(state.rows);
      pager.style.display = 'flex';
      const end = Math.min(state.total, state.from + state.rows.length);
      document.getElementById('pageInfo').textContent = state.total ? `${state.from + 1}-${end} of ${state.total}` : '0 of 0';
      document.getElementById('prev').disabled = state.from <= 0;
      document.getElementById('next').disabled = end >= state.total;
    } else if (state.tab === 'hotspots') {
      pane.innerHTML = renderRows(state.summary.hotspots || []);
      pager.style.display = 'none';
    } else if (state.tab === 'categories') {
      const cats = state.summary.categories || [];
      pane.innerHTML = cats.length ? `<table><thead><tr><th>Ecosystem</th><th>Vulnerabilities</th><th>Critical/High</th><th>Fixable</th></tr></thead><tbody>${
        cats.map((c) => `<tr><td>${esc(c.name)}</td><td>${c.count}</td><td>${c.critical}</td><td>${c.fixable}</td></tr>`).join('')
      }</tbody></table>` : '<p class="muted pad">No ecosystems.</p>';
      pager.style.display = 'none';
    } else if (state.tab === 'findings') {
      const f = state.summary.findings || [];
      pane.innerHTML = f.length ? `<ul class="findings">${f.map((x) => `<li class="f-${esc(x.severity)}"><strong>${esc(x.code)}</strong> ${esc(x.message)}</li>`).join('')}</ul>` : '<p class="muted pad">No audit findings.</p>';
      pager.style.display = 'none';
    }
    pane.querySelectorAll('tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        state.selected = Number(tr.dataset.idx);
        pane.querySelectorAll('tr.sel').forEach((el) => el.classList.remove('sel'));
        tr.classList.add('sel');
        send({ type: 'detail', index: state.selected });
      });
    });
  }

  function renderDetail(r) {
    const el = document.getElementById('detail');
    if (!r) { el.innerHTML = '<p class="muted pad">No details.</p>'; return; }
    el.innerHTML = `
      <div class="dhead"><span class="badge b-${esc(r.badge.toLowerCase())}">${esc(r.badge)}</span> <strong>${esc(r.name)}</strong></div>
      <dl class="kv">
        <dt>OSV ID</dt><dd class="mono">${esc(r.id)}</dd>
        <dt>Aliases</dt><dd class="mono">${esc((r.aliases || []).join(', ') || 'None')}</dd>
        <dt>Package</dt><dd class="mono">${esc(r.packageSpec)} (${esc(r.ecosystem)})</dd>
        <dt>Severity</dt><dd class="mono">${esc(r.severity)}${r.cvss ? ` (CVSS ${esc(r.cvss)})` : ''}</dd>
        <dt>Fixed version</dt><dd class="mono">${esc(r.fixedDisplay)}</dd>
        <dt>Lockfile</dt><dd class="mono">${esc(r.path)} (${esc(r.sourceType)})</dd>
        ${r.vector ? `<dt>CVSS Vector</dt><dd class="mono">${esc(r.vector)}</dd>` : ''}
      </dl>
      <h4>Advisory details</h4>
      <pre class="code">${esc(r.details)}</pre>
      ${r.references && r.references.length ? `<h4>References</h4><ul class="refs">${r.references.slice(0, 6).map((u) => `<li class="mono">${esc(u)}</li>`).join('')}</ul>` : ''}
    `;
  }

  window.addEventListener('message', (e) => {
    const m = e.data;
    if (!m || typeof m !== 'object') return;
    if (m.type === 'init') {
      if (m.error) { app.innerHTML = `<p class="err pad">${esc(m.error)}</p>`; return; }
      state.summary = m.summary;
      state.pageSize = m.pageSize || 100;
      state.from = 0;
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderShell();
    } else if (m.type === 'page') {
      state.from = m.from || 0;
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderLeft();
    } else if (m.type === 'detail') {
      renderDetail(m.row);
    } else if (m.type === 'hint') {
      const h = document.getElementById('hint');
      if (h) h.textContent = m.text || '';
    }
  });

  send({ type: 'ready' });
})();

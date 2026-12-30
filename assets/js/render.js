// render.js — turns an EmailAnalysis object into safe DOM.
// Every value derived from the (hostile) email is HTML-escaped. Raw HTML
// bodies are NEVER injected into the page.

import { SEVERITY_ORDER } from './patterns.js';
import { pivotLinks, cyberChefLink, shellCommands } from './pivots.js';

const extLink = ([label, href]) =>
  `<a class="pivot" href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`;

export function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const sevClass = (s) => `sev-${String(s).toLowerCase()}`;

function sevBadge(s) {
  return `<span class="badge ${sevClass(s)}">${esc(s)}</span>`;
}

function section(title, id, bodyHtml, count) {
  return `
    <section class="card" id="${id}">
      <h2 class="card-title">${esc(title)}${count != null ? ` <span class="count">${count}</span>` : ''}</h2>
      ${bodyHtml}
    </section>`;
}

export function renderReport(a, opts = {}) {
  const redact = !!opts.redact;
  const r = (v) => (redact ? redactRecipient(v, opts.recipient) : v);
  const bySeverity = (x, y) => SEVERITY_ORDER[y.severity] - SEVERITY_ORDER[x.severity];
  const flagList = (flags) => flags.length
    ? `<ul class="flag-list">${flags.map((f) => `
        <li class="flag ${sevClass(f.severity)}">${sevBadge(f.severity)}<span class="flag-text">${esc(r(f.flag))}</span></li>`).join('')}</ul>`
    : '';
  const paras = (t) => `<p class="step-content">${esc(r(t)).replace(/\n\n/g, '</p><p class="step-content">').replace(/\n/g, '<br>')}</p>`;
  const codeBlock = (c) => c ? `<div class="code-block"><div class="code-title">${esc(c.title)}</div><pre><code>${esc(r(c.code))}</code></pre></div>` : '';

  const ol = (xs) => `<ol class="recs">${xs.map((x) => `<li>${esc(x)}</li>`).join('')}</ol>`;

  // Plain-language answer first; everything technical sits in the expandable part below it.
  const s = a.assessment;
  const result = `
    <section class="card result st-${s.status}" aria-labelledby="result-label">
      <div class="result-head">
        <span class="result-icon" aria-hidden="true">${{ legit: '✓', unsure: '?', scam: '✕' }[s.status]}</span>
        <div><h2 id="result-label">${esc(s.label)}</h2><p class="result-pct">${esc(s.percentText)}</p></div>
      </div>
      <div class="meter" aria-hidden="true"><span class="meter-mark" style="left:${s.scamPercent}%"></span></div>
      <div class="meter-ends" aria-hidden="true"><span>Legit</span><span>Not sure</span><span>Scam</span></div>
      <div class="actions-grid">
        <div><h3 class="step-title">Why</h3><ul class="recs">${s.reasons.map((x) => `<li>${esc(r(x))}</li>`).join('')}</ul></div>
        <div><h3 class="step-title">What to do</h3>${ol(a.actions.individual)}</div>
      </div>
      <p class="hint">The percentage is an estimate from the warning signs found, not a guarantee.</p>
    </section>`;

  // 1. Verdict — one line, with confidence.
  const verdict = `
    <div class="verdict ${sevClass(a.severity)}">
      <div class="verdict-line">${sevBadge(a.severity)}<span class="verdict-cat">${esc(a.category)}</span>
        <span class="verdict-sub">${esc(a.subtitle)}</span>
        <span class="conf conf-${esc(a.confidence.toLowerCase())}">${esc(a.confidence)} confidence</span></div>
      <p class="verdict-tldr">${esc(a.tldr)} <span class="verdict-why">${esc(a.confidenceReason)} · received ${esc(a.date)}</span></p>
    </div>`;

  // 2. Evidence — each analysis step shows the flags it raised (what) and its reasoning + raw data (why).
  const steps = a.analysis.map((st) => {
    const flags = a.redFlags.filter((f) => f.source === st.source).sort(bySeverity);
    return `
      <div class="step">
        <h3 class="step-title">${esc(st.step)}${flags.length ? ` <span class="count">${flags.length}</span>` : ''}</h3>
        ${flagList(flags)}
        ${paras(st.content)}
        ${codeBlock(st.codeBlock)}
      </div>`;
  }).join('');
  const flaggedCount = a.emailHeaders.filter((h) => h.flagged).length;
  const headerRows = a.emailHeaders.map((h) => `
    <tr class="${h.flagged ? 'flagged' : ''}">
      <td class="h-key">${h.flagged ? '<span class="flag-dot" title="' + esc(h.reason || 'Flagged') + '"></span>' : ''}${esc(h.key)}</td>
      <td class="h-val"><code>${esc(r(h.value))}</code>${h.flagged && h.reason ? `<span class="h-reason">${esc(h.reason)}</span>` : ''}</td>
    </tr>`).join('');
  const at = (a._meta && a._meta.attachments) || [];
  const evidence = section('Evidence', 'sec-evidence', `
    <p class="summary-text">${esc(r(a.summary))}</p>
    ${steps}
    ${at.length ? `<h3 class="step-title">Attachments</h3>
      <div class="table-wrap"><table class="headers"><thead><tr><th>Filename</th><th>Type</th><th>Encoding</th><th>Size</th></tr></thead>
      <tbody>${at.map((x) => `<tr><td>${esc(x.filename)}</td><td><code>${esc(x.contentType)}</code></td><td>${esc(x.encoding)}</td><td>${fmtBytes(x.size)}</td></tr>`).join('')}</tbody></table></div>
      <p class="hint">Attachments are listed for evidence only. They are never opened, saved or run.</p>` : ''}
    ${a.emailHeaders.length ? `<details class="all-headers"><summary>All headers (${a.emailHeaders.length}, ${flaggedCount} flagged)</summary>
      <div class="table-wrap"><table class="headers"><tbody>${headerRows}</tbody></table></div></details>` : ''}
  `, a.redFlags.length);

  // 3. IOCs — value, why it is an indicator, and where to look it up.
  const iocRows = a.iocs.map((i) => `
    <tr><td class="ioc-t">${esc(i.type)}</td><td><code>${esc(r(i.value))}</code></td>
      <td class="ioc-why">${esc(r(i.reason || ''))}</td><td class="ioc-links">${pivotLinks(i.type, r(i.value)).map(extLink).join('')}</td></tr>`).join('');
  const raw = r((a._meta && a._meta.raw) || '');
  const cmds = shellCommands(a.iocs.map((i) => ({ ...i, value: r(i.value) })), at);
  const iocs = section('Indicators of Compromise', 'sec-iocs', `
    ${a.iocs.length ? `<div class="table-wrap"><table class="headers ioc-table"><thead><tr><th>Type</th><th>Value</th><th>Why it matters</th><th>Look up</th></tr></thead><tbody>${iocRows}</tbody></table></div>`
      : '<p class="empty">No indicators of compromise extracted.</p>'}
    <p class="pivot-row">${extLink(['Open raw email in CyberChef', cyberChefLink(raw)])}${extLink(['Any.run sandbox', 'https://app.any.run/'])}</p>
    ${codeBlock(cmds.length && { title: 'Terminal commands (run in an isolated analysis VM)', code: cmds.join('\n') })}
    <p class="hint">Lookup links open third-party sites and send them that value, but only when you click. CyberChef keeps its input in the URL fragment and runs in your browser.</p>
  `, a.iocs.length);

  // 4. MITRE ATT&CK.
  const attack = section('MITRE ATT&CK', 'sec-attack', a.attack.length ? `
    <div class="table-wrap"><table class="headers attack-table"><thead><tr><th>Technique</th><th>Tactic</th><th>What it means</th><th>Seen here because</th></tr></thead><tbody>
    ${a.attack.map((t) => `<tr><td>${extLink([t.id, t.url])}<div class="attack-name">${esc(t.name)}</div></td><td>${esc(t.tactic)}</td>
      <td class="ioc-why">${esc(t.description)}</td><td class="ioc-why">${esc(r(t.why))}</td></tr>`).join('')}
    </tbody></table></div>
    <p class="hint">Mapped from the evidence above to MITRE ATT&amp;CK Enterprise. The mapping is heuristic; open a technique for detections and mitigations.</p>`
    : '<p class="empty">No ATT&amp;CK technique could be mapped from the evidence.</p>', a.attack.length);

  // 5. Actions.
  const actions = section('Actions for organizations', 'sec-actions', `${ol(a.actions.organization)}
    <p class="hint">Steps for individuals are under "What to do" at the top.</p>`);

  return `
    ${result}
    <details class="tech"${opts.techOpen ? ' open' : ''}><summary>Technical details <span>evidence, IOCs, MITRE ATT&amp;CK and steps for security teams</span></summary>
    ${verdict}
    <div class="report-grid">
      ${evidence}
      ${iocs}
      ${attack}
      ${actions}
    </div></details>`;
}

function fmtBytes(n) {
  if (!n && n !== 0) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function redactRecipient(value, recipient) {
  if (!value || !recipient) return value;
  const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const user = recipient.split('@')[0];
  let out = String(value).replace(new RegExp(reEsc(recipient), 'gi'), '[recipient]');
  // Whole word only, so "info@" does not eat "information".
  if (user.length > 2) out = out.replace(new RegExp(`\\b${reEsc(user)}\\b`, 'gi'), '[recipient]');
  return out;
}

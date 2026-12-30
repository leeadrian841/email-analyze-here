// export.js — JSON / Markdown download and print-to-PDF.

import { redactRecipient } from './render.js';
import { shellCommands } from './pivots.js';

function download(filename, text, mime) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function maybeRedact(obj, redact, recipient) {
  if (!redact) return obj;
  const clone = JSON.parse(JSON.stringify(obj));
  const walk = (o) => {
    if (typeof o === 'string') return redactRecipient(o, recipient);
    if (Array.isArray(o)) return o.map(walk);
    if (o && typeof o === 'object') {
      for (const k of Object.keys(o)) o[k] = walk(o[k]);
      return o;
    }
    return o;
  };
  return walk(clone);
}

export function exportJson(analysis, opts = {}) {
  const obj = maybeRedact(analysis, opts.redact, opts.recipient);
  const { _meta, ...clean } = obj;
  download(`${analysis.id}.json`, JSON.stringify(clean, null, 2), 'application/json');
}

export function exportMarkdown(analysis, opts = {}) {
  const a = maybeRedact(analysis, opts.redact, opts.recipient);
  const cell = (v) => String(v == null ? '' : v).replace(/\|/g, '\\|').replace(/\n/g, ' ');
  const L = [];
  L.push(`# ${a.title}`, '');

  L.push('## Result', '', `**${a.assessment.label}** (${a.assessment.percentText})`, '');
  a.assessment.reasons.forEach((x) => L.push(`- ${x}`));
  L.push('', '_The percentage is an estimate from the warning signs found, not a guarantee._', '');

  L.push('## Verdict', '');
  L.push(`**${a.verdict}** (${a.subtitle}) · **${a.confidence} confidence** (${a.confidenceReason}) · received ${a.date}`, '');
  L.push(`> ${a.tldr}`, '');

  L.push('## Evidence', '', a.summary, '');
  a.analysis.forEach((s) => {
    L.push(`### ${s.step}`, '');
    a.redFlags.filter((f) => f.source === s.source).forEach((f) => L.push(`- **[${f.severity}]** ${f.flag}`));
    L.push('', s.content, '');
    if (s.codeBlock) L.push(`**${s.codeBlock.title}**`, '', '```' + (s.codeBlock.language || ''), s.codeBlock.code, '```', '');
  });

  L.push('## Indicators of Compromise', '');
  if (a.iocs.length) {
    L.push('| Type | Value | Why it matters |', '|---|---|---|');
    a.iocs.forEach((i) => L.push(`| ${i.type} | \`${cell(i.value)}\` | ${cell(i.reason)} |`));
  } else L.push('_None extracted._');
  L.push('');
  const cmds = shellCommands(a.iocs, (a._meta && a._meta.attachments) || []);
  if (cmds.length) L.push('**Pivot commands**', '', '```bash', ...cmds, '```', '');

  L.push('## MITRE ATT&CK', '');
  if (a.attack.length) {
    L.push('| Technique | Tactic | What it means | Seen here because |', '|---|---|---|---|');
    a.attack.forEach((t) => L.push(`| [${t.id}](${t.url}) ${t.name} | ${t.tactic} | ${cell(t.description)} | ${cell(t.why)} |`));
  } else L.push('_No technique mapped._');
  L.push('');

  L.push('## Actions', '', '### Individuals', '');
  a.actions.individual.forEach((x, i) => L.push(`${i + 1}. ${x}`));
  L.push('', '### Organizations / security team', '');
  a.actions.organization.forEach((x, i) => L.push(`${i + 1}. ${x}`));
  L.push('');

  L.push('## Appendix: Email Headers', '');
  L.push('| Flag | Header | Value |', '|---|---|---|');
  a.emailHeaders.forEach((h) => L.push(`| ${h.flagged ? '⚑' : ''} | ${cell(h.key)} | \`${cell(h.value)}\` |`));
  L.push('');
  L.push('---', '_Generated locally in-browser by Email Analyze Here. No data left this machine._');

  download(`${analysis.id}.md`, L.join('\n'), 'text/markdown');
}

export function exportPdf() {
  // Browser print dialog → "Save as PDF". A print stylesheet handles layout.
  window.print();
}

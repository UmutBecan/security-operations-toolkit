import { summarize, exitCode } from './report.mjs';
import { domainStatus } from './markdown.mjs';
import { bulkSenderReadiness } from './readiness.mjs';

// Findings can embed attacker-controlled DNS or HTTP text, so every value is escaped. The page has no
// script, no external resource and no inline event handler: it can be mailed or opened from a file share.
export function htmlEscape(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

const MARK = { fail: ['✕', 'Fail'], error: ['✕', 'Error'], warn: ['▲', 'Warn'], info: ['●', 'Note'], pass: ['✓', 'Pass'] };
const ORDER = { fail: 0, error: 1, warn: 2, info: 3 };
const STATUS_TEXT = { 'ACTION REQUIRED': 'Action required', REVIEW: 'Review', OK: 'OK' };

// Colours are paired with a symbol and a word, and every text/background pair is at least 7:1 (WCAG AAA).
const CSS = `
:root{color-scheme:light}
body{font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#111;background:#fff;margin:0;padding:24px;max-width:1000px}
h1{font-size:1.5rem;margin:0 0 4px}h2{font-size:1.15rem;margin:28px 0 8px}
.meta{color:#333;margin:0 0 16px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #767676;vertical-align:top}
th{background:#f0f0f0}
td.n,th.n{text-align:right}
.s{font-weight:700;white-space:nowrap}
.s-fail,.s-error{color:#8a0000}.s-warn{color:#5c3b00}.s-info{color:#003d80}.s-pass{color:#0a4d1c}
.verdict{font-weight:700}
.rem{color:#222}
@media print{body{padding:0}}
`;

export function formatHtml(results, { generatedAt = new Date().toISOString(), check = 'all' } = {}) {
  const all = results.flatMap((r) => r.findings);
  const total = summarize(all);
  const overall = exitCode(all) === 2 ? 'Action required' : (total.warn > 0 ? 'Review recommended' : 'No issues');
  const out = [
    '<!doctype html><html lang="en"><head><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1">',
    '<title>Domain security posture report</title>',
    `<style>${CSS}</style></head><body><main>`,
    '<h1>Domain security posture report</h1>',
    `<p class="meta">Generated ${htmlEscape(generatedAt)} · checks: ${htmlEscape(check)} · domains: ${results.length} · overall: <span class="verdict">${htmlEscape(overall)}</span></p>`,
    '<h2>Summary</h2><table><thead><tr><th>Domain</th><th>Status</th><th>Bulk-sender mail</th><th class="n">Fail</th><th class="n">Error</th><th class="n">Warn</th><th class="n">Pass</th></tr></thead><tbody>',
  ];
  for (const { domain, findings } of results) {
    const c = summarize(findings);
    const st = domainStatus(findings);
    const r = bulkSenderReadiness(findings);
    const mark = st === 'OK' ? MARK.pass : (st === 'REVIEW' ? MARK.warn : MARK.fail);
    const cls = st === 'OK' ? 'pass' : (st === 'REVIEW' ? 'warn' : 'fail');
    out.push(`<tr><th scope="row">${htmlEscape(domain)}</th><td class="s s-${cls}">${mark[0]} ${STATUS_TEXT[st]}</td><td>${r ? htmlEscape(r.verdict) : 'not checked'}</td><td class="n">${c.fail}</td><td class="n">${c.error}</td><td class="n">${c.warn}</td><td class="n">${c.pass}</td></tr>`);
  }
  out.push('</tbody></table>');

  let any = false;
  for (const { domain, findings } of results) {
    const items = findings
      .filter((f) => f.status === 'fail' || f.status === 'error' || f.status === 'warn' || (f.status === 'info' && f.remediation))
      .sort((a, b) => ORDER[a.status] - ORDER[b.status]);
    if (items.length === 0) continue;
    if (!any) out.push('<h2>Findings</h2>');
    any = true;
    out.push(`<h3>${htmlEscape(domain)}</h3><table><thead><tr><th>Severity</th><th>Area</th><th>Finding</th><th>Remediation</th></tr></thead><tbody>`);
    for (const f of items) {
      const m = MARK[f.status];
      const text = f.detail ? `${f.title}. ${f.detail}` : f.title;
      out.push(`<tr><td class="s s-${f.status}">${m[0]} ${m[1]}</td><td>${htmlEscape(f.check)}</td><td>${htmlEscape(text)}</td><td class="rem">${f.remediation ? htmlEscape(f.remediation) : ''}</td></tr>`);
    }
    out.push('</tbody></table>');
  }
  if (!any) out.push('<p>No findings need attention.</p>');
  out.push('<p class="meta">Read-only checks of public DNS, TLS and HTTP data. Findings marked Note are optional hardening.</p></main></body></html>');
  return out.join('\n');
}

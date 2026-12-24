const LABEL = { pass: 'PASS', warn: 'WARN', fail: 'FAIL', info: 'INFO', error: 'ERR ' };

export function summarize(findings) {
  const counts = { pass: 0, warn: 0, fail: 0, info: 0, error: 0 };
  for (const f of findings) counts[f.status] += 1;
  return counts;
}

// 0 = no failures, 2 = at least one fail or error. (1 is reserved for usage errors.)
export function exitCode(findings) {
  return findings.some((f) => f.status === 'fail' || f.status === 'error') ? 2 : 0;
}

const URGENCY = { fail: 0, error: 1, warn: 2 };
const TOP = 5;

// The first lines of a text report: one verdict line, then what to fix first. items: [{ finding, domain? }]
function verdictLines(items, scope = '') {
  const c = summarize(items.map((i) => i.finding));
  const open = items.filter((i) => i.finding.status in URGENCY)
    .sort((a, b) => URGENCY[a.finding.status] - URGENCY[b.finding.status]);
  if (open.length === 0) {
    const clean = 'No failures or warnings in the checks that ran.';
    // A macro is only an info finding, but the total it hides must not read as OK.
    const macro = items.filter((i) => i.finding.id === 'spf/lookup-macro');
    if (macro.length === 0) return [`Verdict: OK. ${scope}${clean}`];
    const where = macro[0].domain ? ` for ${macro.map((i) => i.domain).join(', ')}` : '';
    return [`Verdict: CANNOT TELL. ${scope}SPF lookup total cannot be told${where} (macro). ${clean}`];
  }
  const counts = [
    c.fail && `${c.fail} failed`,
    c.error && `${c.error} could not be checked`,
    c.warn && `${c.warn} warning${c.warn === 1 ? '' : 's'}`,
  ].filter(Boolean).join(', ');
  const lines = [`Verdict: ${c.fail + c.error > 0 ? 'ACTION REQUIRED' : 'REVIEW'}. ${scope.replace('. ', ', ')}${counts}.`, 'Fix first:'];
  for (const { finding: f, domain } of open.slice(0, TOP)) {
    lines.push(`  ${LABEL[f.status]}  ${domain ? `${domain} ` : ''}[${f.check}] ${f.title}`);
  }
  if (open.length > TOP) lines.push(`  and ${open.length - TOP} more below`);
  return lines;
}

export function formatText(domain, findings) {
  const lines = [`Target: ${domain}`, ...verdictLines(findings.map((finding) => ({ finding }))), ''];
  let current;
  for (const f of findings) {
    if (f.check !== current) {
      current = f.check;
      lines.push(`[${current.toUpperCase()}]`);
    }
    lines.push(`  ${LABEL[f.status]}  ${f.title}`);
    if (f.detail) lines.push(`        ${f.detail}`);
    if (f.remediation) lines.push(`        → ${f.remediation}`);
  }
  const c = summarize(findings);
  lines.push('', `Summary: ${c.pass} pass · ${c.warn} warn · ${c.fail} fail · ${c.info} info · ${c.error} error`);
  return lines.join('\n');
}

// Findings where watching over time helps: a certificate that is expired or about to expire.
const HINT_IDS = new Set(['tls/expired', 'tls/expiring-soon', 'tls/expiring']);
export const hintIsRelevant = (findings) => findings.some((f) => HINT_IDS.has(f.id));

// One-line pointer at the end of a single-domain text report (never in --json); suppressed by --no-hint.
export function nextStepHint(domain) {
  return `Next: continuous monitoring and change alerts for ${domain} → https://korantix.io/en?domain=${encodeURIComponent(domain)}`;
}

const worst = (c) => (c.fail + c.error > 0 ? 'FAIL' : c.warn > 0 ? 'WARN' : 'OK');

// Multi-domain text report: every domain's full report, then one summary table. results: [{ domain, findings }]
export function formatBatchText(results) {
  const blocks = results.map((r) => formatText(r.domain, r.findings));
  const width = Math.max(6, ...results.map((r) => r.domain.length));
  const rows = results.map(({ domain, findings }) => {
    const c = summarize(findings);
    return `  ${domain.padEnd(width)}  ${String(c.fail).padStart(4)}  ${String(c.error).padStart(5)}  ${String(c.warn).padStart(4)}  ${String(c.pass).padStart(4)}  ${worst(c)}`;
  });
  const total = summarize(results.flatMap((r) => r.findings));
  const items = results.flatMap(({ domain, findings }) => findings.map((finding) => ({ finding, domain })));
  return [
    ...verdictLines(items, `${results.length} domain${results.length === 1 ? '' : 's'}. `),
    '',
    blocks.join('\n\n----\n\n'),
    '',
    `Batch summary: ${results.length} domain(s)`,
    `  ${'DOMAIN'.padEnd(width)}  ${'FAIL'.padStart(4)}  ${'ERROR'.padStart(5)}  ${'WARN'.padStart(4)}  ${'PASS'.padStart(4)}  RESULT`,
    ...rows,
    `  ${'TOTAL'.padEnd(width)}  ${String(total.fail).padStart(4)}  ${String(total.error).padStart(5)}  ${String(total.warn).padStart(4)}  ${String(total.pass).padStart(4)}  ${worst(total)}`,
  ].join('\n');
}

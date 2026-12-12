// Remediation tracking: compare two --json reports (single domain or --file batch) and say what was fixed,
// what is new and what is still open. Open = a finding with status warn, fail or error. The same finding is
// identified by domain + rule id + key, so a changed title or detail does not make it look new.

const OPEN = new Set(['warn', 'fail', 'error']);

export function indexReport(report) {
  const domains = Array.isArray(report?.domains) ? report.domains : (report?.domain ? [report] : null);
  if (!domains) throw new Error('not a secops --json report (no "domain" or "domains")');
  const map = new Map();
  for (const d of domains) {
    for (const f of d.findings || []) {
      if (!f.id || !OPEN.has(f.status)) continue;
      map.set(`${d.domain}|${f.id}|${f.key ?? ''}`, { domain: d.domain, ...f });
    }
  }
  return { map, checkedAt: report.checkedAt };
}

export function compareReports(oldReport, newReport) {
  const a = indexReport(oldReport);
  const b = indexReport(newReport);
  const fixed = [...a.map].filter(([k]) => !b.map.has(k)).map(([, v]) => v);
  const added = [...b.map].filter(([k]) => !a.map.has(k)).map(([, v]) => v);
  const open = [...b.map].filter(([k]) => a.map.has(k)).map(([, v]) => v);
  return { oldAt: a.checkedAt, newAt: b.checkedAt, fixed, new: added, stillOpen: open };
}

// Exit 2 only when something new and serious appeared; fixing things or leaving old warnings never fails a pipeline.
export const compareExitCode = (r) => (r.new.some((f) => f.status === 'fail' || f.status === 'error') ? 2 : 0);

const line = (f) => `  ${f.domain}  ${f.id}${f.key ? ` [${f.key}]` : ''}  ${f.title}`;

export function formatComparison(r) {
  const lines = [`Compared ${r.oldAt ?? 'older report'} with ${r.newAt ?? 'newer report'}`, ''];
  const block = (name, list) => {
    lines.push(`${name}: ${list.length}`);
    for (const f of list) lines.push(line(f));
    lines.push('');
  };
  block('Fixed since the older report', r.fixed);
  block('New since the older report', r.new);
  block('Still open', r.stillOpen);
  lines.push(`Result: ${r.fixed.length} fixed, ${r.new.length} new, ${r.stillOpen.length} still open`);
  return lines.join('\n');
}

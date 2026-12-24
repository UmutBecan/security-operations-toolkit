// Remediation tracking: compare two --json reports (single domain or --file batch) and say what was fixed,
// what is new and what is still open. Open = a finding with status warn, fail or error. The same finding is
// identified by domain + rule id + key, so a changed title or detail does not make it look new.
// A finding that is gone only because the newer run could not look is listed as "could not re-check", never as fixed.

const OPEN = new Set(['warn', 'fail', 'error']);
const MAIL_CHECKS = new Set(['mx', 'spf', 'dmarc', 'mta-sts', 'tls-rpt', 'dkim']);
const EXPIRY = ['tls/expiring', 'tls/expiring-soon', 'tls/expired'];

const group = (check) => (MAIL_CHECKS.has(check) ? 'mail' : check);

// True when an error finding means that the check behind the old finding did not run.
function blocks(error, old) {
  if (error.status !== 'error') return false;
  if (error.check === 'mail') return MAIL_CHECKS.has(old.check);
  if (error.check !== old.check) return false;
  if (error.key !== undefined && old.key !== undefined) return error.key === old.key;
  // The dns check makes three independent lookups: dns/ns-*, dns/caa-* and dns/mx-*.
  const part = /^dns\/(ns|caa|mx)-lookup-error$/.exec(error.id)?.[1];
  return part ? old.id.startsWith(`dns/${part}-`) : true;
}

// When the newer run has the finding on the left, it did not evaluate the old findings that match on the right.
const HIDES = {
  'spf/multiple': (id) => id.startsWith('spf/') && id !== 'spf/missing',
  'spf/lookup-unknown': (id) => id === 'spf/lookup-limit' || id === 'spf/void-lookups',
  'spf/lookup-macro': (id) => id === 'spf/lookup-limit',
  'spf/void-unknown': (id) => id === 'spf/void-lookups',
  'dmarc/multiple': (id) => id.startsWith('dmarc/') && id !== 'dmarc/missing',
  'dmarc/policy-invalid': (id) => id === 'dmarc/policy-none' || id === 'dmarc/test-mode',
  'mta-sts/invalid-record': (id) => id.startsWith('mta-sts/'),
  'mta-sts/policy-unavailable': (id) => id.startsWith('mta-sts/') && id !== 'mta-sts/invalid-record',
  'mta-sts/policy-invalid': (id) => ['mta-sts/mode-testing', 'mta-sts/mx-mismatch', 'mta-sts/max-age-low'].includes(id),
  'mx/lookup-error': (id) => id === 'mta-sts/mx-mismatch',
  'mta-sts/missing': (id) => id.startsWith('mta-sts/'),
  'tls-rpt/missing': (id) => id.startsWith('tls-rpt/'),
  'headers/http-error': (id) => id !== 'headers/not-https' && id.startsWith('headers/'),
  'disclosure/missing': (id) => id.startsWith('disclosure/'),
  'disclosure/http-error': (id) => id.startsWith('disclosure/'),
};

// True when the newer findings of a domain cannot show whether an old finding still exists.
function cannotTell(old, findings) {
  // Every check reports at least one finding, so a check without any was not part of the newer run.
  if (findings.length > 0 && !findings.some((f) => group(f.check) === group(old.check))) return true;
  if (findings.some((f) => blocks(f, old))) return true;
  if (old.status === 'error') return false; // a lookup that failed before and answers now
  if (findings.some((f) => HIDES[f.id]?.(old.id))) return true;
  // Every selector that is checked reports at least one finding, so this one was not checked.
  return old.check === 'dkim' && findings.length > 0 && !findings.some((f) => f.check === 'dkim' && f.key === old.key);
}

// The newer finding replaces the old one: a certificate moved closer to its expiry date, or the record is gone.
function superseded(old, findings) {
  const i = EXPIRY.indexOf(old.id);
  if (i >= 0) return findings.some((f) => EXPIRY.indexOf(f.id) > i);
  return ['spf', 'dmarc'].includes(old.check) && old.status !== 'error' && old.id !== `${old.check}/missing`
    && findings.some((f) => f.id === `${old.check}/missing`);
}

// True when the user or the domain moved to other DKIM selectors, as opposed to a lookup that failed to find them.
export function selectorDropped(old, findings) {
  return old.check === 'dkim' && findings.some((f) => f.check === 'dkim')
    && !findings.some((f) => f.check === 'dkim' && f.key === old.key)
    && !findings.some((f) => f.status === 'error' && MAIL_CHECKS.has(f.check));
}

export function indexReport(report) {
  const domains = Array.isArray(report?.domains) ? report.domains : (report?.domain ? [report] : null);
  if (!domains) throw new Error('not a secops --json report (no "domain" or "domains")');
  const map = new Map();
  const findings = new Map();
  for (const d of domains) {
    findings.set(d.domain, d.findings || []);
    for (const f of d.findings || []) {
      if (!f.id || !OPEN.has(f.status)) continue;
      map.set(`${d.domain}|${f.id}|${f.key ?? ''}`, { domain: d.domain, ...f });
    }
  }
  return { map, findings, checkedAt: report.checkedAt };
}

// evaluated: domain -> all findings of the newer run, for a caller that passes a report with only some of them.
export function compareReports(oldReport, newReport, evaluated) {
  const a = indexReport(oldReport);
  const b = indexReport(newReport);
  const all = evaluated ?? b.findings;
  const seen = (f) => all.get(f.domain) ?? [];
  const gone = [...a.map].filter(([k]) => !b.map.has(k)).map(([, v]) => v).filter((f) => !superseded(f, seen(f)));
  const notChecked = gone.filter((f) => !all.has(f.domain) || cannotTell(f, seen(f)));
  const fixed = gone.filter((f) => !notChecked.includes(f));
  const added = [...b.map].filter(([k]) => !a.map.has(k)).map(([, v]) => v);
  const open = [...b.map].filter(([k]) => a.map.has(k)).map(([, v]) => v);
  return { oldAt: a.checkedAt, newAt: b.checkedAt, fixed, new: added, stillOpen: open, notChecked };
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
  if (r.notChecked.length > 0) block('Could not re-check', r.notChecked);
  const held = r.notChecked.length > 0 ? `, ${r.notChecked.length} could not be re-checked` : '';
  lines.push(`Result: ${r.fixed.length} fixed, ${r.new.length} new, ${r.stillOpen.length} still open${held}`);
  return lines.join('\n');
}

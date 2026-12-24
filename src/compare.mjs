// Remediation tracking: compare two --json reports (single domain or --file batch) and say what was fixed,
// what is new and what is still open. Open = a finding with status warn, fail or error. The same finding is
// identified by domain + rule id + key, so a changed title or detail does not make it look new.
// A finding that is gone only because the newer run could not look is listed as "could not re-check", never as fixed.

const OPEN = new Set(['warn', 'fail', 'error']);
const MAIL_CHECKS = new Set(['mx', 'spf', 'dmarc', 'mta-sts', 'tls-rpt', 'dkim']);
// MTA-STS findings that come from the TXT record; every other one needs the policy file.
const MTA_STS_RECORD = new Set(['mta-sts/missing', 'mta-sts/invalid-record', 'mta-sts/policy-unavailable']);
const EXPIRY = ['tls/expiring', 'tls/expiring-soon', 'tls/expired'];

const group = (check) => (MAIL_CHECKS.has(check) ? 'mail' : check);

// True when an error finding means that the check behind the old finding did not run.
function blocks(error, old) {
  if (error.status !== 'error') return false;
  if (error.check === 'mail') return MAIL_CHECKS.has(old.check);
  if (error.check !== old.check) return false;
  // The dns check makes three independent lookups: dns/ns-*, dns/caa-* and dns/mx-*.
  const part = /^dns\/(ns|caa|mx)-lookup-error$/.exec(error.id)?.[1];
  return part ? old.id.startsWith(`dns/${part}-`) : true;
}

// True when the newer findings of a domain cannot show whether an old finding still exists.
export function cannotTell(old, findings) {
  const has = (id) => findings.some((f) => f.id === id);
  // Every check reports at least one finding, so a check without any was not part of the newer run.
  if (findings.length > 0 && !findings.some((f) => group(f.check) === group(old.check))) return true;
  if (findings.some((f) => blocks(f, old))) return true;
  if (old.id === 'spf/lookup-limit') return has('spf/lookup-unknown') || has('spf/lookup-macro');
  if (old.check === 'mta-sts') {
    return (has('mta-sts/policy-unavailable') && !MTA_STS_RECORD.has(old.id))
      || (old.id === 'mta-sts/mx-mismatch' && has('mx/lookup-error'));
  }
  if (old.check === 'dkim') {
    // Without the MX hosts the provider is unknown, so its default selectors may not have been checked.
    return has('dkim/not-evaluated')
      || (has('mx/lookup-error') && !findings.some((f) => f.check === 'dkim' && f.key === old.key));
  }
  return false;
}

// A certificate that moved closer to its expiry date was not fixed; the newer finding replaces the old one.
const superseded = (old, findings) => {
  const i = EXPIRY.indexOf(old.id);
  return i >= 0 && findings.some((f) => EXPIRY.indexOf(f.id) > i);
};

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

export function compareReports(oldReport, newReport) {
  const a = indexReport(oldReport);
  const b = indexReport(newReport);
  const seen = (f) => b.findings.get(f.domain) ?? [];
  const gone = [...a.map].filter(([k]) => !b.map.has(k)).map(([, v]) => v).filter((f) => !superseded(f, seen(f)));
  const notChecked = gone.filter((f) => b.findings.has(f.domain) && cannotTell(f, seen(f)));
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

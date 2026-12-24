// Bulk-sender readiness: a plain answer to "would Gmail, Yahoo and Outlook accept mail from this domain?"
//
// Derived only from findings the mail check already produced. It looks at the three things the providers
// require of senders above about 5,000 messages a day to their users: a valid SPF record, DKIM signing and a
// published DMARC record (at least p=none). It does NOT check alignment, sending volume, complaint rates,
// one-click unsubscribe or reverse DNS, and it says so in its output.

const ids = (findings) => new Set(findings.filter((f) => f.id).map((f) => f.id));

function spfItem(set) {
  if (set.has('spf/missing')) return { name: 'SPF', ok: false, note: 'no SPF record' };
  if (set.has('spf/multiple')) return { name: 'SPF', ok: false, note: 'more than one SPF record (invalid)' };
  if (set.has('spf/plus-all')) return { name: 'SPF', ok: false, note: 'ends with +all, which allows anyone' };
  if (set.has('spf/lookup-error')) return { name: 'SPF', ok: null, note: 'DNS lookup failed' };
  if (set.has('spf/lookup-limit')) return { name: 'SPF', ok: false, note: 'more than 10 DNS lookups (permanent error)' };
  if (set.has('spf/lookup-unknown') || set.has('spf/lookup-macro')) return { name: 'SPF', ok: null, note: 'record present, lookup total cannot be told' };
  if (set.has('spf/record')) return { name: 'SPF', ok: true, note: 'record present' };
  return { name: 'SPF', ok: null, note: 'not evaluated' };
}

function dmarcItem(set) {
  if (set.has('dmarc/missing')) return { name: 'DMARC', ok: false, note: 'no DMARC record (p=none is enough to start)' };
  if (set.has('dmarc/multiple')) return { name: 'DMARC', ok: false, note: 'more than one DMARC record (invalid)' };
  if (set.has('dmarc/lookup-error')) return { name: 'DMARC', ok: null, note: 'DNS lookup failed' };
  if (set.has('dmarc/policy-fallback-none')) return { name: 'DMARC', ok: null, note: 'invalid policy: RFC 9989 receivers act as if p=none, others may ignore the record' };
  if (set.has('dmarc/policy-invalid')) return { name: 'DMARC', ok: false, note: 'invalid policy and no valid rua, so receivers ignore the record' };
  if (set.has('dmarc/record')) return { name: 'DMARC', ok: true, note: 'record present' };
  return { name: 'DMARC', ok: null, note: 'not evaluated' };
}

// A key found at a selector is evidence that DKIM signing exists. A selector that is NOT found is evidence of
// nothing when the selector was only guessed from the mail provider (the domain may sign with another one), so
// that case stays UNKNOWN. Only a selector the user named can show a gap.
function dkimItem(set) {
  const auto = set.has('dkim/provider-selectors');
  if (set.has('dkim/key-ok')) return { name: 'DKIM', ok: true, note: auto ? 'key found at the provider default selector' : 'key found at a selector you named' };
  if (set.has('dkim/key-below-2048') && !set.has('dkim/revoked') && !set.has('dkim/invalid-key')) {
    return { name: 'DKIM', ok: true, note: 'key found, but shorter than 2048 bits (rotate it)' };
  }
  const hard = ['dkim/invalid-key', 'dkim/key-too-short', 'dkim/revoked'].filter((id) => set.has(id));
  if (hard.length > 0) return { name: 'DKIM', ok: false, note: 'selector problem: ' + hard.join(', ') };
  if (set.has('dkim/selector-not-found')) {
    return auto
      ? { name: 'DKIM', ok: null, note: 'provider default selectors not found; the domain may sign with another one, pass --dkim-selector <name>' }
      : { name: 'DKIM', ok: false, note: 'no key at the selector you named' };
  }
  return { name: 'DKIM', ok: null, note: 'not checked: DKIM keys cannot be listed from DNS, so pass --dkim-selector <name>' };
}

// Returns null when the mail check did not run (nothing to say).
export function bulkSenderReadiness(findings) {
  if (!findings.some((f) => f.check === 'spf' || f.check === 'dmarc')) return null;
  const set = ids(findings);
  const items = [spfItem(set), dkimItem(set), dmarcItem(set)];
  let verdict;
  if (items.some((i) => i.ok === false)) verdict = 'NOT READY';
  else if (items.every((i) => i.ok === true)) verdict = 'READY';
  else verdict = 'CANNOT TELL';
  return { verdict, items, limits: 'Alignment, sending volume, complaint rate, one-click unsubscribe and reverse DNS are not checked.' };
}

const MARK = { true: 'OK     ', false: 'MISSING', null: 'UNKNOWN' };

export function formatReadiness(result) {
  if (!result) return '';
  const lines = ['Bulk-sender readiness (Gmail, Yahoo, Outlook; senders above ~5,000 messages a day): ' + result.verdict];
  for (const i of result.items) lines.push(`  ${MARK[i.ok]}  ${i.name.padEnd(5)}  ${i.note}`);
  lines.push(`  Not checked: ${result.limits.replace(/ are not checked\.$/, '')}.`);
  return lines.join('\n');
}

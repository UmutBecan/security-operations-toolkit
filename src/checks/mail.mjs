import { promises as dns } from 'node:dns';
import { finding } from '../finding.mjs';
import { parseTags } from '../txt.mjs';
import { checkMtaSts, evaluateTlsRpt, fetchPolicy as fetchMtaStsPolicy } from './mta-sts.mjs';
import { dkimNotEvaluated, evaluateDkim } from './dkim.mjs';
import { isSpfRecord, walkSpf } from './spf.mjs';

export { parseTags };

const NO_DATA = new Set(['ENODATA', 'ENOTFOUND']);
const SPF_LOOKUP_LIMIT = 10;
const SPF_VOID_LIMIT = 2;

// TXT records arrive as arrays of <=255 byte chunks; join them per RFC 7208 §3.3.
export async function lookupTxt(name) {
  try {
    return (await dns.resolveTxt(name)).map((chunks) => chunks.join(''));
  } catch (err) {
    if (NO_DATA.has(err.code)) return [];
    throw err;
  }
}

export async function lookupMx(name) {
  try {
    return await dns.resolveMx(name);
  } catch (err) {
    if (NO_DATA.has(err.code)) return [];
    throw err;
  }
}

// False only for NXDOMAIN, the RFC 9989 section 3.2.13 meaning of a non-existent domain. A name without records exists.
export async function domainExists(name) {
  try {
    await dns.resolveTxt(name);
    return true;
  } catch (err) {
    if (err.code === 'ENOTFOUND') return false;
    if (err.code === 'ENODATA') return true;
    throw err;
  }
}

// A/AAAA lookup, used only to evaluate RFC 5321 section 5.1 "implicit MX" when a domain has no MX records.
export async function lookupAddresses(name) {
  const one = async (fn) => {
    try { return await fn(name); } catch (err) {
      if (NO_DATA.has(err.code)) return [];
      throw err;
    }
  };
  const [a, aaaa] = await Promise.all([one((n) => dns.resolve4(n)), one((n) => dns.resolve6(n))]);
  return { a, aaaa };
}

// Findings for the lookup limit from a walkSpf() result.
function spfLookupFindings(walk) {
  const total = `${walk.count} DNS-querying term${walk.count === 1 ? '' : 's'}`;
  const unchecked = walk.unchecked.length > 0 ? `Void lookups not checked for: ${walk.unchecked.join(', ')}.` : undefined;
  const macros = walk.macros.map((t) => `"${t}" uses a macro: its target depends on the sender, so it was not followed`);
  const reasons = [...walk.problems, ...macros].join('; ');
  const out = [];
  if (walk.count > SPF_LOOKUP_LIMIT) {
    out.push(finding('spf', 'fail', `${walk.complete ? '' : 'At least '}${total}, counting include: and redirect= (limit ${SPF_LOOKUP_LIMIT})`, {
      id: 'spf/lookup-limit',
      detail: reasons || 'A receiver stops with a permanent error past the limit (RFC 7208 section 4.6.4).',
      remediation: 'Remove unused includes or replace them with ip4/ip6 terms.',
    }));
  } else if (!walk.complete) {
    const title = `Cannot tell the SPF lookup total: at least ${total} (limit ${SPF_LOOKUP_LIMIT})`;
    out.push(walk.problems.length > 0
      ? finding('spf', 'warn', title, {
        id: 'spf/lookup-unknown', detail: reasons, remediation: 'Fix or remove the terms named above, then run the check again.',
      })
      : finding('spf', 'info', title, { id: 'spf/lookup-macro', detail: reasons }));
  } else {
    out.push(finding('spf', 'info', `${total} in total, counting include: and redirect= (limit ${SPF_LOOKUP_LIMIT})`, {
      id: 'spf/lookup-count', detail: unchecked,
    }));
  }
  if (walk.voids > SPF_VOID_LIMIT) {
    out.push(finding('spf', 'warn', `${walk.voids} SPF lookups return no records (RFC 7208 section 4.6.4 limit: ${SPF_VOID_LIMIT})`, {
      id: 'spf/void-lookups',
      remediation: 'Remove terms that point at names with no records; receivers may answer with a permanent error.',
    }));
  } else if (walk.failed.length > 0) {
    out.push(finding('spf', 'info', 'Cannot tell the number of void lookups: some DNS lookups failed', {
      id: 'spf/void-unknown', detail: walk.failed.join(', '),
    }));
  }
  return out;
}

// walk: the walkSpf() result for this record. Without it only the top level is counted.
export function evaluateSpf(txtRecords, walk) {
  const spf = txtRecords.filter(isSpfRecord);
  if (spf.length === 0) {
    return [finding('spf', 'fail', 'No SPF record found', {
      id: 'spf/missing',
      remediation: 'Publish one TXT record starting with "v=spf1" that lists your sending services and ends with "-all" or "~all".',
    })];
  }
  if (spf.length > 1) {
    return [finding('spf', 'fail', `Multiple SPF records (${spf.length})`, {
      id: 'spf/multiple',
      detail: 'RFC 7208 treats more than one SPF record as a permanent error.',
      remediation: 'Merge them into a single v=spf1 record.',
    })];
  }

  const record = spf[0].trim();
  const terms = record.split(/\s+/).slice(1);
  const out = [finding('spf', 'info', 'SPF record', { id: 'spf/record', detail: record })];

  const all = terms.find((t) => /^[+\-~?]?all$/i.test(t));
  const hasRedirect = terms.some((t) => /^redirect=/i.test(t));
  if (!all) {
    out.push(hasRedirect
      ? finding('spf', 'info', 'Policy delegated with redirect=', { id: 'spf/delegated' })
      : finding('spf', 'warn', 'No "all" mechanism — unlisted senders are not rejected', {
        id: 'spf/no-all',
        remediation: 'End the record with "-all" (or "~all" while rolling out).',
      }));
  } else {
    const q = /^[+\-~?]/.test(all) ? all[0] : '+';
    if (q === '+') {
      out.push(finding('spf', 'fail', `"${all}" allows any server to send as this domain`, {
        id: 'spf/plus-all',
        remediation: 'Replace with "-all" or "~all".',
      }));
    } else if (q === '?') {
      out.push(finding('spf', 'warn', '"?all" (neutral) gives receivers no guidance', {
        id: 'spf/neutral-all',
        remediation: 'Use "-all" or "~all".',
      }));
    } else if (q === '~') {
      out.push(finding('spf', 'pass', '"~all" softfail policy', { id: 'spf/softfail' }));
    } else {
      out.push(finding('spf', 'pass', '"-all" hardfail policy', { id: 'spf/hardfail' }));
    }
  }

  if (walk) out.push(...spfLookupFindings(walk));
  else {
    const lookups = terms.filter((t) => /^[+\-~?]?(include:|a(:|\/|$)|mx(:|\/|$)|ptr(:|$)|exists:)/i.test(t)
      || /^redirect=/i.test(t)).length;
    if (lookups > SPF_LOOKUP_LIMIT) {
      out.push(finding('spf', 'fail', `${lookups} DNS-querying terms at top level (limit ${SPF_LOOKUP_LIMIT})`, {
        id: 'spf/lookup-limit',
        remediation: 'Remove unused includes or flatten the record.',
      }));
    } else {
      out.push(finding('spf', 'info', `${lookups} DNS-querying terms at top level (limit ${SPF_LOOKUP_LIMIT}; nested includes not counted)`, { id: 'spf/lookup-count' }));
    }
  }

  if (terms.some((t) => /^[+\-~?]?ptr(:|$)/i.test(t))) {
    out.push(finding('spf', 'warn', '"ptr" mechanism is deprecated (RFC 7208 §5.5)', {
      id: 'spf/ptr',
      remediation: 'Replace "ptr" with explicit ip4/ip6 or include terms.',
    }));
  }
  return out;
}

// The version value is case-sensitive; a record with another value is ignored (RFC 9989 section 4.7).
const isDmarcRecord = (r) => /^[vV]\s*=\s*DMARC1\s*(;|$)/.test(r.trim());
const isMiscased = (r) => !isDmarcRecord(r) && /^v\s*=\s*DMARC1\s*(;|$)/i.test(r.trim());

// Names (after "_dmarc.") visited by the RFC 9989 section 4.10 DNS Tree Walk when the Author Domain itself
// publishes no policy: the immediate parent (or, above 8 labels, the name shortened to 7 labels), then each
// further parent up to the TLD. At most 7 names, so with the initial query never more than 8 lookups.
export function treeWalkTargets(domain) {
  const labels = domain.split('.');
  const n = labels.length;
  const start = n <= 8 ? 1 : n - 7;
  const out = [];
  for (let i = start; i < n; i += 1) out.push(labels.slice(i).join('.'));
  return out;
}

// RFC 9989 section 4.10.1 policy discovery. `lookup` is injectable so the walk is testable offline.
// The Author Domain's own record wins. Otherwise the record of the Organizational Domain applies, or else the one of
// the Public Suffix Domain (psd=y). A parent with several DMARC records yields none (discarded, steps 2 and 6).
// Several records at the Author Domain itself are returned, to report the mistake; the inherited policy is not read.
export async function discoverDmarc(domain, lookup = lookupTxt) {
  const queried = [];
  const miscased = []; // names whose record receivers ignore because of its letter case
  const ask = async (target) => {
    const name = `_dmarc.${target}`;
    queried.push(name);
    const txt = await lookup(name);
    if (txt.some(isMiscased)) miscased.push(name);
    return txt.filter(isDmarcRecord);
  };
  const own = await ask(domain);
  if (own.length > 0) return { records: own, name: domain, inherited: false, queried, miscased };
  const inherit = (hit) => ({ records: [hit.record], name: hit.target, inherited: true, queried, miscased });
  let last = null; // the valid record with the fewest labels so far
  for (const target of treeWalkTargets(domain)) {
    const found = await ask(target);
    if (found.length !== 1) continue;
    const hit = { target, record: found[0] };
    const psd = (parseTags(hit.record).psd || '').toLowerCase();
    if (psd === 'n') return inherit(hit);
    if (psd === 'y') {
      // The Organizational Domain is one label below the PSD (section 4.10.2). Records further down do not apply.
      const org = domain.split('.').slice(-(target.split('.').length + 1)).join('.');
      return inherit(last?.target === org ? last : hit);
    }
    last = hit;
  }
  return last ? inherit(last) : { records: [], name: null, inherited: false, queried, miscased };
}

const POLICIES = new Set(['none', 'quarantine', 'reject']);
const isPolicy = (v) => POLICIES.has((v ?? '').toLowerCase());
// At least one reporting URI: a scheme and something after it; a mailto: needs an address.
const hasReportUri = (rua) => (rua || '').split(',').map((u) => u.trim())
  .some((u) => (/^mailto:/i.test(u) ? /^mailto:[^\s@]+@[^\s@]+$/i.test(u) : /^[a-z][a-z0-9+.-]*:[^\s]+$/i.test(u)));

// exists: false when the domain is known not to exist, so that an inherited "np" applies.
export function evaluateDmarc(txtRecords, { inheritedFrom, queried, miscased = [], exists = true } = {}) {
  const dmarc = txtRecords.filter(isDmarcRecord);
  if (dmarc.length === 0) {
    const scope = queried && queried.length > 0
      ? `Queried ${queried.join(', ')}; none held a DMARC record (RFC 9989 section 4.10 DNS tree walk).`
      : 'Only _dmarc.<domain> was queried; parent-domain policy was not checked.';
    return [finding('dmarc', 'fail', 'No DMARC record found', {
      id: 'dmarc/missing',
      detail: miscased.length > 0 ? `${scope} Ignored: the record at ${miscased.join(', ')}, because its version is not exactly "DMARC1".` : scope,
      remediation: 'Publish a TXT record at _dmarc.<domain>, starting with "v=DMARC1; p=none; rua=mailto:..." and tighten to quarantine/reject after reviewing reports.',
    })];
  }
  if (dmarc.length > 1) {
    return [finding('dmarc', 'fail', `Multiple DMARC records (${dmarc.length})`, {
      id: 'dmarc/multiple',
      detail: 'Receivers discard all DMARC records when more than one is published (RFC 9989 section 4.10).',
      remediation: 'Keep exactly one record.',
    })];
  }

  const record = dmarc[0].trim();
  const tags = parseTags(record);
  const inherited = Boolean(inheritedFrom);
  const out = [finding('dmarc', 'info',
    inherited ? `DMARC record inherited from _dmarc.${inheritedFrom}` : 'DMARC record',
    { id: 'dmarc/record', detail: record })];
  // A record found on a parent applies to this subdomain through "sp" ("np" when the subdomain does not exist),
  // falling back to "p" (RFC 9989 section 4.10.1).
  let polTag = 'p';
  if (inherited && tags.sp !== undefined) polTag = 'sp';
  if (inherited && !exists && tags.np !== undefined) polTag = 'np';
  // One invalid p, sp or np spoils the whole record: it acts as p=none with a valid rua, and not at all without one.
  const invalid = ['p', 'sp', 'np'].filter((t) => (t === 'p' || tags[t] !== undefined) && !isPolicy(tags[t]));
  const p = invalid.length > 0 ? 'none' : tags[polTag].toLowerCase();

  if (invalid.length > 0) {
    const fallback = hasReportUri(tags.rua);
    out.push(finding('dmarc', 'fail', `Missing or invalid policy (${invalid.map((t) => `${t}=${tags[t] ?? ''}`).join(', ')})`, {
      id: 'dmarc/policy-invalid',
      detail: fallback ? undefined : 'The record has no valid rua either, so receivers apply no DMARC processing (RFC 9989 section 4.10.1).',
      remediation: 'Set p=none, p=quarantine or p=reject. The optional sp and np tags take the same values.',
    }));
    if (fallback) {
      out.push(finding('dmarc', 'info', 'Receivers that follow RFC 9989 act as if p=none was published', {
        id: 'dmarc/policy-fallback-none',
        detail: 'RFC 9989 section 4.10.1: an invalid policy with a valid rua is handled as p=none, so spoofed mail is not blocked.',
      }));
    }
  } else if (p === 'reject') out.push(finding('dmarc', 'pass', `Policy ${polTag}=reject`, { id: 'dmarc/policy-reject' }));
  else if (p === 'quarantine') out.push(finding('dmarc', 'pass', `Policy ${polTag}=quarantine`, { id: 'dmarc/policy-quarantine' }));
  else {
    out.push(finding('dmarc', 'warn', `Policy ${polTag}=none — monitoring only, spoofed mail is not blocked`, {
      id: 'dmarc/policy-none',
      remediation: 'Move to quarantine, then reject, once reports show legitimate senders pass.',
    }));
  }

  // "pct" was removed by RFC 9989 (Appendix A.6; registered as historic). Under section 4.7 unknown tags
  // MUST be ignored, so RFC 9989 receivers apply the policy to all failing mail. RFC 7489 receivers may still sample.
  if (tags.pct !== undefined) {
    const n = Number(tags.pct);
    const harmless = Number.isFinite(n) && n >= 100;
    out.push(finding('dmarc', harmless ? 'info' : 'warn',
      `Legacy "pct=${tags.pct}" tag — removed in RFC 9989 and ignored by receivers that follow it`, {
        id: 'dmarc/legacy-pct',
        detail: harmless
          ? 'pct=100 equals the default, so behaviour is unchanged.'
          : `Receivers following RFC 9989 apply the policy to all failing mail, not ${tags.pct}%. Receivers still on RFC 7489 may sample by pct, so behaviour differs by receiver.`,
        remediation: 'Remove pct. To keep a policy in test mode use t=y (RFC 9989 section 4.7: failing mail is handled one level below the published policy); omit t or use t=n to enforce fully.',
      }));
  }
  if (tags.t !== undefined) {
    const t = tags.t.toLowerCase();
    if (t === 'y') {
      if (p === 'none') {
        out.push(finding('dmarc', 'info', 't=y has no effect with a "none" policy (RFC 9989 section 4.7)', { id: 'dmarc/test-mode-noop' }));
      } else {
        out.push(finding('dmarc', 'warn', `Test mode t=y — failing mail is handled one level below ${polTag}=${p}`, {
          id: 'dmarc/test-mode',
          detail: 'RFC 9989 section 4.7: reject is applied as quarantine and quarantine as none while t=y.',
          remediation: 'Remove t=y (or set t=n) once reports show legitimate senders pass.',
        }));
      }
    } else if (t !== 'n') {
      out.push(finding('dmarc', 'warn', `Invalid t value "${tags.t}" (expected y or n)`, {
        id: 'dmarc/invalid-t',
        remediation: 'Use t=y while testing, or t=n / omit it to enforce.',
      }));
    }
  }
  if (!tags.rua) {
    out.push(finding('dmarc', 'warn', 'No aggregate reporting address (rua)', {
      id: 'dmarc/no-rua',
      remediation: 'Add rua=mailto:<address> to receive aggregate reports.',
    }));
  }
  return out;
}

// RFC 5321 section 5.1: with no MX records the domain's own A/AAAA acts as an implicit MX (preference 0),
// so an empty MX answer does not mean "no mail". Only a Null MX (RFC 7505, "0 .") declares that.
export function evaluateMx(mxRecords, addresses = { a: [], aaaa: [] }) {
  if (mxRecords.length === 0) {
    const addrs = [...(addresses.a || []), ...(addresses.aaaa || [])];
    if (addrs.length > 0) {
      return [finding('mx', 'warn', "No MX records — mail falls back to the domain's own A/AAAA address (implicit MX)", {
        id: 'mx/implicit',
        detail: `RFC 5321 section 5.1 treats the host itself as the mail exchanger (${addrs.join(', ')}).`,
        remediation: 'If this domain should receive mail, publish explicit MX records. If it should not, publish a Null MX ("0 .", RFC 7505).',
      })];
    }
    return [finding('mx', 'info', 'No MX records and no A/AAAA records — nothing to deliver mail to', {
      id: 'mx/none',
      detail: 'Only a Null MX ("0 .", RFC 7505) explicitly states that a domain accepts no mail.',
    })];
  }
  if (mxRecords.length === 1 && mxRecords[0].exchange === '') {
    return [finding('mx', 'info', 'Null MX (RFC 7505) — domain explicitly accepts no mail', { id: 'mx/null' })];
  }
  const hosts = [...mxRecords].sort((a, b) => a.priority - b.priority)
    .map((r) => `${r.priority} ${r.exchange}`).join(', ');
  return [finding('mx', 'info', `${mxRecords.length} MX record(s)`, { id: 'mx/list', detail: hosts })];
}

// Default DKIM selectors that mail providers use for the domains they host. A selector cannot be discovered from
// DNS, but two public signals tell us who hosts the mail: the MX host, and the "include:" terms in the SPF record.
// The SPF signal matters because many domains put a mail security gateway in front of their mailbox provider, so
// the MX names the gateway and says nothing about Microsoft 365 or Google Workspace behind it, while SPF still
// lists the provider that actually sends. Both signals are a convention, not proof: a domain can sign with other
// selectors, so a miss is reported as information, never as a failure.
const PROVIDERS = [
  { name: 'Microsoft 365', mx: /\.mail\.protection\.outlook\.com\.?$/i, spf: /(^|\s)include:spf\.protection\.outlook\.com(\s|$)/i, selectors: ['selector1', 'selector2'] },
  { name: 'Google Workspace', mx: /(^|\.)(aspmx\.l\.google\.com|googlemail\.com|google\.com)\.?$/i, spf: /(^|\s)include:_spf\.google\.com(\s|$)/i, selectors: ['google'] },
  { name: 'Yandex 360', mx: /(^|\.)mx\.yandex\.(net|ru|com)\.?$/i, spf: /(^|\s)include:_spf\.yandex\.(net|ru|com)(\s|$)/i, selectors: ['mail'] },
];

// mxHosts: exchange names; spfRecord: the v=spf1 text or ''. Returns null, or every provider seen with the
// signals that showed it ("MX" and/or "SPF"). A hybrid domain lists several providers, and all are checked.
export function providerSelectors(mxHosts, spfRecord = '') {
  const found = [];
  for (const p of PROVIDERS) {
    const via = [];
    if (mxHosts.some((h) => p.mx.test(h))) via.push('MX');
    if (p.spf.test(spfRecord)) via.push('SPF');
    if (via.length > 0) found.push({ provider: p.name, selectors: p.selectors, via });
  }
  if (found.length === 0) return null;
  return {
    found,
    provider: found.map((f) => f.provider).join(' + '),
    selectors: [...new Set(found.flatMap((f) => f.selectors))],
    via: [...new Set(found.flatMap((f) => f.via))],
  };
}

// Without --dkim-selector DKIM is reported as "not evaluated", never as missing: a selector cannot be
// discovered from DNS, so absence cannot be proven. `deps` makes every network call injectable for offline tests.
export async function checkMail(domain, { dkimSelectors = [], deps = {} } = {}) {
  const d = {
    lookupTxt, lookupMx, lookupAddresses, domainExists, fetchPolicy: fetchMtaStsPolicy, ...deps,
  };
  let mxHosts = [];
  const section = async (check, fn, key) => {
    try { return await fn(); } catch (err) {
      return [finding(check, 'error', `DNS lookup failed (${err.code || err.message})`, { id: `${check}/lookup-error`, key })];
    }
  };
  const mx = await section('mx', async () => {
    const records = await d.lookupMx(domain);
    mxHosts = records.map((r) => r.exchange).filter(Boolean);
    return evaluateMx(records, records.length === 0 ? await d.lookupAddresses(domain) : undefined);
  });
  // Read once: a failure is then always reported by the SPF section below, not only seen by the provider lookup.
  const domainTxt = d.lookupTxt(domain);
  domainTxt.catch(() => {});
  let spfRecord = '';
  if (dkimSelectors.length === 0) {
    try { spfRecord = (await domainTxt).find((r) => /^v=spf1(\s|$)/i.test(r.trim())) || ''; } catch { /* reported by the spf section */ }
  }
  const auto = dkimSelectors.length === 0 ? providerSelectors(mxHosts, spfRecord) : null;
  const selectors = auto ? auto.selectors : dkimSelectors;
  const parts = await Promise.all([
    section('spf', async () => {
      const txt = await domainTxt;
      const records = txt.filter(isSpfRecord);
      return evaluateSpf(txt, records.length === 1 ? await walkSpf(domain, records[0], d) : undefined);
    }),
    section('dmarc', async () => {
      const found = await discoverDmarc(domain, d.lookupTxt);
      const needsExists = found.inherited && parseTags(found.records[0]).np !== undefined;
      return evaluateDmarc(found.records, {
        inheritedFrom: found.inherited ? found.name : undefined,
        queried: found.queried,
        miscased: found.miscased,
        exists: needsExists ? await d.domainExists(domain) : true,
      });
    }),
    section('mta-sts', () => checkMtaSts(domain, { lookupTxt: d.lookupTxt, fetchPolicy: d.fetchPolicy, mxHosts })),
    section('tls-rpt', async () => evaluateTlsRpt(await d.lookupTxt(`_smtp._tls.${domain}`))),
    selectors.length === 0
      ? [dkimNotEvaluated()]
      : Promise.all(selectors.map((sel) => section('dkim', async () => evaluateDkim(sel, domain, await d.lookupTxt(`${sel}._domainkey.${domain}`)), sel)))
        .then((r) => (auto
          ? [finding('dkim', 'info', `Mail is hosted at ${auto.provider} (seen in ${auto.via.join(' and ')}); checked its default DKIM selector(s): ${auto.selectors.join(', ')}`, {
            id: 'dkim/provider-selectors',
            detail: 'Providers publish DKIM under well-known selector names. This is a convention, not proof: pass --dkim-selector to check the selectors you actually use.',
          }), ...r.flat().map((x) => (x.id === 'dkim/selector-not-found' ? { ...x, status: 'info' } : x))]
          : r.flat())),
  ]);
  return [...mx, ...parts.flat()];
}

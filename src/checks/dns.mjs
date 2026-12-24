import { promises as dns } from 'node:dns';
import { finding } from '../finding.mjs';

// DNS operations hygiene from public data only: name server redundancy, CAA, and reverse DNS of the MX hosts.
// Every lookup is injectable (`deps`) so the check is testable offline.

const NO_DATA = new Set(['ENODATA', 'ENOTFOUND', 'ENOENT']);
const MAX_MX_HOSTS = 5;

const safe = async (fn, fallback = []) => {
  try { return await fn(); } catch (err) {
    if (NO_DATA.has(err.code)) return fallback;
    throw err;
  }
};

export function evaluateNs(nsRecords) {
  const hosts = [...new Set(nsRecords.map((n) => String(n).toLowerCase().replace(/\.$/, '')))];
  if (hosts.length === 0) return [finding('dns', 'warn', 'No NS records found for this name', { id: 'dns/ns-single', detail: 'Only a zone apex has NS records; if this is a subdomain, check its parent zone.' })];
  if (hosts.length < 2) {
    return [finding('dns', 'warn', `Only one name server (${hosts[0]})`, {
      id: 'dns/ns-single',
      remediation: 'Publish at least two name servers, ideally in different networks (RFC 2182 section 5).',
    })];
  }
  return [finding('dns', 'pass', `${hosts.length} name servers`, { id: 'dns/ns-ok', detail: hosts.join(', ') })];
}

export function evaluateCaa(caaRecords) {
  if (caaRecords.length === 0) {
    return [finding('dns', 'info', 'No CAA record: any certificate authority may issue for this domain', {
      id: 'dns/caa-missing',
      remediation: 'Publish a CAA record that lists only the certificate authorities you use (RFC 8659), e.g. 0 issue "letsencrypt.org".',
    })];
  }
  const issuers = caaRecords.filter((r) => r.issue !== undefined || r.issuewild !== undefined)
    .map((r) => r.issue ?? r.issuewild).map((v) => (v === '' || v === ';' ? '(none allowed)' : v));
  return [finding('dns', 'pass', 'CAA record restricts certificate issuance', { id: 'dns/caa-present', detail: [...new Set(issuers)].join(', ') || undefined })];
}

// Forward-confirmed reverse DNS for one MX host: its address has a PTR name that resolves back to the same address.
export async function checkMxReverse(host, { resolve4, reverse }) {
  const addrs = [...await safe(() => resolve4(host))].sort(); // DNS answers rotate; always look at the same one
  if (addrs.length === 0) return { host, status: 'no-address' };
  const ip = addrs[0];
  const names = await safe(() => reverse(ip));
  if (names.length === 0) return { host, ip, status: 'no-ptr' };
  for (const name of names) {
    const back = await safe(() => resolve4(name));
    if (back.includes(ip)) return { host, ip, status: 'ok', ptr: name };
  }
  return { host, ip, status: 'mismatch', ptr: names[0] };
}

export async function checkDns(domain, { deps = {} } = {}) {
  const d = {
    resolveNs: (n) => dns.resolveNs(n),
    resolveCaa: (n) => dns.resolveCaa(n),
    resolveMx: (n) => dns.resolveMx(n),
    resolve4: (n) => dns.resolve4(n),
    reverse: (ip) => dns.reverse(ip),
    ...deps,
  };
  const section = async (opts, fn) => {
    try { return await fn(); } catch (err) {
      return [finding('dns', 'error', `DNS lookup failed (${err.code || err.message})`, opts)];
    }
  };
  const [ns, caa, mx] = await Promise.all([
    section({ id: 'dns/ns-lookup-error' }, async () => evaluateNs(await safe(() => d.resolveNs(domain)))),
    section({ id: 'dns/caa-lookup-error' }, async () => evaluateCaa(await safe(() => d.resolveCaa(domain)))),
    section({ id: 'dns/mx-lookup-error' }, async () => {
      const hosts = [...await safe(() => d.resolveMx(domain))]
        .sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange))
        .map((r) => r.exchange).filter(Boolean).slice(0, MAX_MX_HOSTS);
      const results = await Promise.all(hosts.map((h) => checkMxReverse(h, d)));
      return results.flatMap((r) => {
        if (r.status === 'ok') return [finding('dns', 'pass', `MX ${r.host} has matching reverse DNS`, { id: 'dns/mx-ptr-ok', key: r.host, detail: `${r.ip} -> ${r.ptr}` })];
        if (r.status === 'no-address') return [];
        if (r.status === 'no-ptr') {
          return [finding('dns', 'warn', `MX ${r.host} (${r.ip}) has no reverse DNS`, {
            id: 'dns/mx-ptr-missing', key: r.host,
            remediation: 'Ask the hosting provider to publish a PTR record for the mail server address. Many receivers distrust servers without one.',
          })];
        }
        return [finding('dns', 'warn', `MX ${r.host} (${r.ip}) reverse name ${r.ptr} does not resolve back to it`, {
          id: 'dns/mx-ptr-mismatch', key: r.host,
          remediation: 'Make the PTR name and its A record point to each other (forward-confirmed reverse DNS).',
        })];
      });
    }),
  ]);
  return [...ns, ...caa, ...mx];
}

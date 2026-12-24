import { finding } from '../finding.mjs';

// security.txt (RFC 9116): does the domain say where to report a vulnerability, and is the file still current?
// Read-only: one HTTPS GET of /.well-known/security.txt.

export async function fetchSecurityTxt(domain, { timeoutMs = 10_000 } = {}) {
  const res = await fetch(`https://${domain}/.well-known/security.txt`, {
    redirect: 'follow',
    signal: AbortSignal.timeout(timeoutMs),
    headers: { 'user-agent': 'security-operations-toolkit/1.3 (+defensive posture check)' },
  });
  const text = (await res.text()).slice(0, 20_000);
  return { status: res.status, contentType: res.headers.get('content-type') || '', text };
}

export function evaluateSecurityTxt({ status, contentType, text }, now = new Date()) {
  if (status >= 400 && status !== 404 && status !== 410) {
    return [finding('disclosure', 'info', `security.txt could not be read: HTTP ${status}`, { id: 'disclosure/http-error' })];
  }
  const looksLikeHtml = /<html|<!doctype/i.test(text.slice(0, 200));
  if (status === 404 || status === 410 || looksLikeHtml || text.trim() === '') {
    return [finding('disclosure', 'info', 'No security.txt: researchers have no published way to report a vulnerability', {
      id: 'disclosure/missing',
      remediation: 'Publish /.well-known/security.txt with Contact and Expires fields (RFC 9116).',
    })];
  }
  const field = (name) => [...text.matchAll(new RegExp(`^${name}:\\s*(.+)$`, 'gim'))].map((m) => m[1].trim());
  const out = [];
  const contacts = field('Contact');
  if (contacts.length === 0) {
    out.push(finding('disclosure', 'warn', 'security.txt has no Contact field', { id: 'disclosure/no-contact', remediation: 'Add at least one "Contact:" line (mailto: or https: URI).' }));
  }
  const expires = field('Expires')[0];
  if (!expires) {
    out.push(finding('disclosure', 'warn', 'security.txt has no Expires field', { id: 'disclosure/no-expires', remediation: 'Add "Expires:" with a date within the next year (RFC 9116 section 2.5.5).' }));
  } else if (Number.isNaN(Date.parse(expires))) {
    out.push(finding('disclosure', 'warn', 'security.txt Expires is not a valid date', { id: 'disclosure/no-expires', detail: expires }));
  } else if (new Date(expires) < now) {
    out.push(finding('disclosure', 'warn', `security.txt expired on ${expires}`, { id: 'disclosure/expired', remediation: 'Review the contact details and publish a new Expires date.' }));
  }
  if (out.length === 0) out.push(finding('disclosure', 'pass', 'security.txt present, with Contact and a future Expires', { id: 'disclosure/ok', detail: contacts.join(', ') }));
  if (!/text\/plain/i.test(contentType)) {
    out.push(finding('disclosure', 'info', `security.txt served as "${contentType || 'no content type'}", RFC 9116 requires text/plain`, { id: 'disclosure/content-type' }));
  }
  return out;
}

export async function checkDisclosure(domain, { deps = {} } = {}) {
  const fetcher = deps.fetchSecurityTxt || fetchSecurityTxt;
  try { return evaluateSecurityTxt(await fetcher(domain)); } catch (err) {
    const reason = err.cause?.code || err.code || err.name || 'error';
    return [finding('disclosure', 'error', `HTTPS request to ${domain} failed (${reason})`, { id: 'disclosure/request-error' })];
  }
}

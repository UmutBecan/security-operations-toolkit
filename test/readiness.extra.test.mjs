import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { bulkSenderReadiness, formatReadiness } from '../src/readiness.mjs';
import { checkMail, providerSelectors } from '../src/checks/mail.mjs';
import { run } from '../src/cli.mjs';
import { finding } from '../src/finding.mjs';
import { RULES } from '../src/rules.mjs';

const f = (check, id, status = 'info') => finding(check, status, id, { id });

test('readiness: nothing to say when the mail check did not run', () => {
  assert.equal(bulkSenderReadiness([f('tls', 'tls/valid', 'pass')]), null);
  assert.equal(formatReadiness(null), '');
});

test('readiness: missing SPF or DMARC means NOT READY', () => {
  const r = bulkSenderReadiness([f('spf', 'spf/missing', 'fail'), f('dmarc', 'dmarc/record')]);
  assert.equal(r.verdict, 'NOT READY');
  assert.equal(r.items.find((i) => i.name === 'SPF').ok, false);
  const r2 = bulkSenderReadiness([f('spf', 'spf/record'), f('dmarc', 'dmarc/missing', 'fail')]);
  assert.equal(r2.verdict, 'NOT READY');
});

test('readiness: SPF and DMARC present but DKIM unchecked is CANNOT TELL, never READY', () => {
  const r = bulkSenderReadiness([f('spf', 'spf/record'), f('dmarc', 'dmarc/record'), f('dkim', 'dkim/not-evaluated')]);
  assert.equal(r.verdict, 'CANNOT TELL');
  assert.equal(r.items.find((i) => i.name === 'DKIM').ok, null);
});

test('readiness: all three present is READY, and the text lists what is not checked', () => {
  const r = bulkSenderReadiness([f('spf', 'spf/record'), f('dmarc', 'dmarc/record'), f('dkim', 'dkim/key-ok', 'pass')]);
  assert.equal(r.verdict, 'READY');
  const text = formatReadiness(r);
  assert.match(text, /: READY/);
  assert.match(text, /Not checked: .*alignment/i);
});

test('readiness: a selector the user named that is not found is NOT READY', () => {
  const r = bulkSenderReadiness([f('spf', 'spf/record'), f('dmarc', 'dmarc/record'), f('dkim', 'dkim/selector-not-found', 'warn')]);
  assert.equal(r.verdict, 'NOT READY');
});

test('readiness: provider default selectors not found is CANNOT TELL, never NOT READY', () => {
  const r = bulkSenderReadiness([f('spf', 'spf/record'), f('dmarc', 'dmarc/record'),
    f('dkim', 'dkim/provider-selectors'), f('dkim', 'dkim/selector-not-found')]);
  assert.equal(r.verdict, 'CANNOT TELL');
  assert.equal(r.items.find((i) => i.name === 'DKIM').ok, null);
});

test('readiness: a key shorter than 2048 bits still counts as DKIM present', () => {
  const r = bulkSenderReadiness([f('spf', 'spf/record'), f('dmarc', 'dmarc/record'), f('dkim', 'dkim/key-below-2048', 'warn')]);
  assert.equal(r.verdict, 'READY');
});

test('providerSelectors: Microsoft 365 and Google Workspace MX hosts, nothing else', () => {
  assert.deepEqual(providerSelectors(['example-com.mail.protection.outlook.com']).selectors, ['selector1', 'selector2']);
  assert.deepEqual(providerSelectors(['aspmx.l.google.com', 'alt1.aspmx.l.google.com']).selectors, ['google']);
  assert.equal(providerSelectors(['mail.example.com']), null);
  assert.equal(providerSelectors([]), null);
  assert.equal(providerSelectors(['evilgoogle.com']), null);
});

test('providerSelectors: a mail gateway in front hides the provider in MX, but SPF still names it', () => {
  const r = providerSelectors(['gw1.example-gateway.net'], 'v=spf1 include:spf.protection.outlook.com ip4:192.0.2.0/24 -all');
  assert.equal(r.provider, 'Microsoft 365');
  assert.deepEqual(r.via, ['SPF']);
  assert.deepEqual(r.selectors, ['selector1', 'selector2']);
  assert.equal(providerSelectors(['gw1.example-gateway.net'], 'v=spf1 ip4:192.0.2.0/24 -all'), null);
  assert.equal(providerSelectors(['gw.example.net'], 'v=spf1 include:spf.protection.outlook.com.evil.test -all'), null);
});

test('providerSelectors: a hybrid domain checks every provider it uses', () => {
  const r = providerSelectors(['aspmx.l.google.com'], 'v=spf1 include:_spf.google.com include:spf.protection.outlook.com ~all');
  assert.deepEqual(r.found.map((f) => f.provider).sort(), ['Google Workspace', 'Microsoft 365']);
  assert.deepEqual([...r.selectors].sort(), ['google', 'selector1', 'selector2']);
  assert.deepEqual(r.found.find((f) => f.provider === 'Google Workspace').via, ['MX', 'SPF']);
  assert.equal(providerSelectors(['mx.yandex.net'], '').selectors[0], 'mail');
});

function fakeDns(txt, mx) {
  const asked = [];
  return {
    asked,
    deps: {
      lookupTxt: async (name) => { asked.push(name); return txt[name] || []; },
      lookupMx: async () => mx,
      lookupAddresses: async () => ({ a: [], aaaa: [] }),
      fetchPolicy: async () => { throw new Error('no policy'); },
    },
  };
}

test('checkMail: a Microsoft 365 MX makes the default selectors get checked, and says so', async () => {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const p = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const { deps, asked } = fakeDns(
    { 'selector1._domainkey.example.com': [`v=DKIM1; k=rsa; p=${p}`] },
    [{ priority: 0, exchange: 'example-com.mail.protection.outlook.com' }],
  );
  const fs = await checkMail('example.com', { deps });
  const ids = fs.map((x) => x.id);
  assert.ok(asked.includes('selector1._domainkey.example.com'));
  assert.ok(asked.includes('selector2._domainkey.example.com'));
  assert.ok(ids.includes('dkim/provider-selectors'));
  assert.ok(ids.includes('dkim/key-ok'));
  assert.ok(ids.includes('dkim/selector-not-found'), 'selector2 is not published in this fixture');
  assert.equal(fs.find((x) => x.id === 'dkim/selector-not-found').status, 'info', 'a guessed selector that is absent is not a warning');
  assert.ok(!ids.includes('dkim/not-evaluated'));
});

test('checkMail: a gateway MX with an Office 365 SPF include still gets the provider selectors', async () => {
  const { deps, asked } = fakeDns(
    { 'example.com': ['v=spf1 include:spf.protection.outlook.com -all'] },
    [{ priority: 10, exchange: 'gw1.example-gateway.net' }],
  );
  const fs = await checkMail('example.com', { deps });
  assert.ok(asked.includes('selector1._domainkey.example.com'));
  assert.match(fs.find((x) => x.id === 'dkim/provider-selectors').title, /Microsoft 365 \(seen in SPF\)/);
});

test('checkMail: explicit selectors win over the provider guess', async () => {
  const { deps, asked } = fakeDns({}, [{ priority: 0, exchange: 'example-com.mail.protection.outlook.com' }]);
  const fs = await checkMail('example.com', { dkimSelectors: ['custom'], deps });
  assert.ok(asked.includes('custom._domainkey.example.com'));
  assert.ok(!asked.includes('selector1._domainkey.example.com'));
  assert.ok(!fs.some((x) => x.id === 'dkim/provider-selectors'));
});

test('checkMail: an unknown mail host leaves DKIM "not evaluated", never "missing"', async () => {
  const { deps } = fakeDns({}, [{ priority: 10, exchange: 'mail.example.com' }]);
  const fs = await checkMail('example.com', { deps });
  assert.ok(fs.some((x) => x.id === 'dkim/not-evaluated'));
  assert.ok(!fs.some((x) => x.id === 'dkim/selector-not-found'));
});

test('rules: the new finding id is registered', () => {
  assert.ok(RULES['dkim/provider-selectors']);
});

// Simple form: the domain alone runs every check.
function recorder() {
  const calls = [];
  const mk = (name) => async (domain) => { calls.push([name, domain]); return [finding(name, 'pass', `${name} ok`, { id: `${name}/x` })]; };
  return { calls, checks: { mail: mk('mail'), tls: mk('tls'), headers: mk('headers') } };
}

test('CLI: a bare domain runs every check', async () => {
  const { calls, checks } = recorder();
  const lines = [];
  const code = await run(['example.com', '--no-hint'], { checks, out: (l) => lines.push(l), err: () => {} });
  assert.equal(code, 0);
  assert.deepEqual(calls.map((c) => c[0]).sort(), ['headers', 'mail', 'tls']);
  assert.ok(calls.every((c) => c[1] === 'example.com'));
});

test('CLI: --file without a check name runs every check', async () => {
  const { calls, checks } = recorder();
  const code = await run(['--file', 'list.txt'], { checks, out: () => {}, err: () => {}, readFile: () => 'a.example\nb.example\n' });
  assert.equal(code, 0);
  assert.equal(calls.length, 6);
});

test('CLI: the explicit form still works, and an unknown word with a domain is still a usage error', async () => {
  const { calls, checks } = recorder();
  assert.equal(await run(['tls', 'example.com'], { checks, out: () => {}, err: () => {} }), 0);
  assert.deepEqual(calls.map((c) => c[0]), ['tls']);
  assert.equal(await run(['portscan', 'example.com'], { checks, out: () => {}, err: () => {} }), 1);
});

test('CLI: JSON output carries bulkSenderReadiness only when the mail check ran', async () => {
  const mail = async () => [f('spf', 'spf/record'), f('dmarc', 'dmarc/record'), f('dkim', 'dkim/not-evaluated')];
  const tls = async () => [f('tls', 'tls/valid', 'pass')];
  const lines = [];
  await run(['mail', 'example.com', '--json'], { checks: { mail, tls }, out: (l) => lines.push(l), err: () => {} });
  assert.equal(JSON.parse(lines.join('\n')).bulkSenderReadiness.verdict, 'CANNOT TELL');
  const lines2 = [];
  await run(['tls', 'example.com', '--json'], { checks: { mail, tls }, out: (l) => lines2.push(l), err: () => {} });
  assert.equal('bulkSenderReadiness' in JSON.parse(lines2.join('\n')), false);
});

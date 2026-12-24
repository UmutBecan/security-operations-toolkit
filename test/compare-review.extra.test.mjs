// Cases found by an independent review: findings that vanished without being fixed, and fixes that were held back.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareReports } from '../src/compare.mjs';
import { diffState } from '../src/action.mjs';
import { checkMail, discoverDmarc, evaluateDmarc } from '../src/checks/mail.mjs';
import { evaluateSecurityTxt } from '../src/checks/disclosure.mjs';
import { checkDns } from '../src/checks/dns.mjs';
import { finding } from '../src/finding.mjs';

const f = (status, id, extra = {}) => finding(id.split('/')[0], status, extra.title ?? id, { id, ...extra });
const rep = (findings) => ({ domain: 'a.example', checkedAt: 'x', findings });
const batch = (findings) => ({ checkedAt: 'x', domains: [{ domain: 'a.example', findings }] });
const ids = (list) => list.map((x) => x.id);
const compare = (old, now) => { const r = compareReports(rep(old), rep(now)); return { fixed: ids(r.fixed), held: ids(r.notChecked) }; };

// --- GitHub Action ---

test('action: a fix is reported while another check still fails', () => {
  const d = diffState(batch([f('fail', 'tls/untrusted'), f('fail', 'dmarc/missing')]), batch([f('pass', 'tls/trusted'), f('fail', 'dmarc/missing')]));
  assert.deepEqual([ids(d.fixed), ids(d.open)], [['tls/untrusted'], ['dmarc/missing']]);
});

test('action: a failure that could not be checked stays open and in the state while another check still fails', () => {
  const d = diffState(batch([f('fail', 'tls/untrusted'), f('fail', 'dmarc/missing')]), batch([f('error', 'tls/connect-error'), f('fail', 'dmarc/missing')]));
  assert.deepEqual(d.fixed, []);
  assert.deepEqual(ids(d.open), ['dmarc/missing', 'tls/untrusted']);
  assert.ok(ids(d.state.domains[0].findings).includes('tls/untrusted'));
});

test('action: a DKIM selector that is no longer checked is neither fixed nor open for ever', () => {
  const d = diffState(batch([f('fail', 'dkim/invalid-key', { key: 'old' })]), batch([f('pass', 'dkim/key-ok', { key: 'new' })]));
  assert.deepEqual([d.fixed, d.open], [[], []]);
});

test('action: a DKIM selector lost to a failed lookup stays open', () => {
  for (const error of ['mx/lookup-error', 'spf/lookup-error']) {
    const d = diffState(batch([f('fail', 'dkim/invalid-key', { key: 'selector1' })]), batch([f('error', error), f('pass', 'dkim/key-ok', { key: 'google' })]));
    assert.deepEqual(ids(d.open), ['dkim/invalid-key'], error);
  }
});

// --- compare ---

const HELD = [
  ['a DKIM selector the newer run did not check', f('fail', 'dkim/invalid-key', { key: 'custom' }), [f('pass', 'dkim/key-ok', { key: 'google' })]],
  ['an invalid MTA-STS record hides the policy', f('warn', 'mta-sts/mode-testing'), [f('warn', 'mta-sts/invalid-record')]],
  ['an invalid MTA-STS record: the policy was not fetched', f('warn', 'mta-sts/policy-unavailable'), [f('warn', 'mta-sts/invalid-record')]],
  ['an invalid MTA-STS policy file', f('warn', 'mta-sts/max-age-low'), [f('info', 'mta-sts/record'), f('warn', 'mta-sts/policy-invalid')]],
  ['a second SPF record', f('fail', 'spf/plus-all'), [f('fail', 'spf/multiple')]],
  ['a second DMARC record', f('warn', 'dmarc/no-rua'), [f('fail', 'dmarc/multiple')]],
  ['an invalid DMARC policy', f('warn', 'dmarc/policy-none'), [f('info', 'dmarc/record'), f('fail', 'dmarc/policy-invalid')]],
  ['SPF void lookups that failed', f('warn', 'spf/void-lookups'), [f('info', 'spf/record'), f('info', 'spf/void-unknown')]],
  ['SPF includes that failed', f('warn', 'spf/void-lookups'), [f('info', 'spf/record'), f('warn', 'spf/lookup-unknown')]],
  ['a security.txt that could not be read', f('warn', 'disclosure/expired'), [f('info', 'disclosure/http-error')]],
];
for (const [name, old, now] of HELD) {
  test(`compare: ${name} is "could not re-check"`, () => assert.deepEqual(compare([old], now), { fixed: [], held: [old.id] }));
}

test('compare: parts that were evaluated next to an invalid policy can still be fixed', () => {
  assert.deepEqual(compare([f('warn', 'dmarc/no-rua')], [f('info', 'dmarc/record'), f('fail', 'dmarc/policy-invalid')]).fixed, ['dmarc/no-rua']);
  assert.deepEqual(compare([f('warn', 'mta-sts/content-type')], [f('warn', 'mta-sts/policy-invalid')]).fixed, ['mta-sts/content-type']);
});

test('compare: a deleted record replaces its old findings, it does not fix them', () => {
  assert.deepEqual(compare([f('warn', 'dmarc/policy-none')], [f('fail', 'dmarc/missing')]), { fixed: [], held: [] });
  assert.deepEqual(compare([f('fail', 'spf/plus-all')], [f('fail', 'spf/missing')]), { fixed: [], held: [] });
  assert.deepEqual(compare([f('error', 'spf/lookup-error')], [f('fail', 'spf/missing')]).fixed, ['spf/lookup-error']);
});

test('compare: a timeout for one DKIM selector does not hold a fix at another', () => {
  const old = [f('fail', 'dkim/invalid-key', { key: 'a' }), f('fail', 'dkim/invalid-key', { key: 'b' })];
  const r = compareReports(rep(old), rep([f('pass', 'dkim/key-ok', { key: 'a' }), f('error', 'dkim/lookup-error', { key: 'b' })]));
  assert.deepEqual([r.fixed.map((x) => x.key), r.notChecked.map((x) => x.key)], [['a'], ['b']]);
});

// --- checks ---

const timeout = async () => { throw Object.assign(new Error('x'), { code: 'ETIMEOUT' }); };
const none = async () => ({ a: [], aaaa: [] });

test('mail: a failed DKIM lookup names its selector', async () => {
  const r = await checkMail('a.example', { dkimSelectors: ['s1'], deps: { lookupTxt: async (n) => (n.startsWith('s1.') ? timeout() : []), lookupMx: async () => [], lookupAddresses: none, fetchPolicy: async () => ({}) } });
  assert.equal(r.find((x) => x.id === 'dkim/lookup-error').key, 's1');
});

test('mail: failed address lookups in SPF are reported, macros are not', async () => {
  const mail = (record, lookupAddresses) => checkMail('a.example', { deps: { lookupTxt: async (n) => (n === 'a.example' ? [record] : []), lookupMx: async () => [{ priority: 1, exchange: 'mx.a.example' }], lookupAddresses, fetchPolicy: async () => ({}) } });
  assert.ok(ids(await mail('v=spf1 a:v1.example -all', timeout)).includes('spf/void-unknown'));
  assert.ok(!ids(await mail('v=spf1 exists:%{i}.v1.example -all', none)).includes('spf/void-unknown'));
});

test('disclosure: only 404 and 410 mean "missing"; other HTTP errors mean the file could not be read', () => {
  for (const status of [401, 403, 429, 500, 503]) {
    for (const text of ['', '<html>error</html>', 'Contact: x']) {
      const r = evaluateSecurityTxt({ status, contentType: 'text/html', text });
      assert.deepEqual([ids(r), r[0].status], [['disclosure/http-error'], 'info'], `${status} ${text}`);
    }
  }
  assert.deepEqual(ids(evaluateSecurityTxt({ status: 410, contentType: '', text: '' })), ['disclosure/missing']);
});

test('dns: the order of DNS answers does not change the result', async () => {
  const run = (flip) => {
    const order = (list) => (flip ? [...list].reverse() : list);
    return checkDns('a.example', { deps: {
      resolveNs: async () => ['n1', 'n2'], resolveCaa: async () => [],
      resolveMx: async () => order(Array.from({ length: 7 }, (_, i) => ({ priority: 10, exchange: `mx${i}.example` }))),
      resolve4: async () => order(['192.0.2.1', '192.0.2.2']),
      reverse: async (ip) => (ip === '192.0.2.1' ? [] : ['ptr.example']),
    } });
  };
  assert.deepEqual(await run(true), await run(false));
});

test('DMARC: the version value is case-sensitive (RFC 9989 section 4.7), and the report says why the record is ignored', async () => {
  const found = await discoverDmarc('example.com', async (n) => (n === '_dmarc.example.com' ? ['v=dmarc1; p=reject'] : []));
  assert.deepEqual(found.records, []);
  const [r] = evaluateDmarc(found.records, found);
  assert.equal(r.id, 'dmarc/missing');
  assert.match(r.detail, /_dmarc\.example\.com.*exactly "DMARC1"/);
  assert.deepEqual(ids(evaluateDmarc(['v=dmarc1; p=reject'])), ['dmarc/missing']);
});

test('compare: a missing record that is now published twice is no longer missing', () => {
  for (const c of ['spf', 'dmarc']) assert.deepEqual(compare([f('fail', `${c}/missing`)], [f('fail', `${c}/multiple`)]).fixed, [`${c}/missing`]);
});

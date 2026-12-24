import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareReports, compareExitCode, formatComparison } from '../src/compare.mjs';
import { finding } from '../src/finding.mjs';

const f = (status, id, extra = {}) => finding(id.split('/')[0], status, extra.title ?? id, { id, ...extra });
const rep = (findings, extra = {}) => ({ domain: 'a.example', checkedAt: '2026-12-01T00:00:00Z', findings, ...extra });
const ids = (list) => list.map((x) => x.id);

// [name, old finding, what the newer report holds]
const HELD = [
  ['a DNS timeout', f('warn', 'dmarc/policy-none'), [f('error', 'dmarc/lookup-error')]],
  ['a failed TLS connection', f('fail', 'tls/untrusted'), [f('error', 'tls/connect-error')]],
  ['a mail check that crashed', f('fail', 'spf/missing'), [f('error', 'mail/lookup-error')]],
  ['an SPF total that cannot be told', f('fail', 'spf/lookup-limit'), [f('warn', 'spf/lookup-unknown')]],
  ['DKIM no longer checked', f('fail', 'dkim/key-too-short', { key: 's1' }), [f('info', 'dkim/not-evaluated')]],
  ['an MTA-STS policy that did not load', f('warn', 'mta-sts/mode-testing'), [f('info', 'mta-sts/record'), f('warn', 'mta-sts/policy-unavailable')]],
  ['MX hosts unknown, so MTA-STS coverage is not checked', f('warn', 'mta-sts/mx-mismatch'), [f('error', 'mx/lookup-error'), f('info', 'mta-sts/policy')]],
  ['MX hosts unknown, so a provider selector is not checked', f('fail', 'dkim/revoked', { key: 's1' }), [f('error', 'mx/lookup-error'), f('pass', 'dkim/key-ok', { key: 'google' })]],
  ['an NS lookup error', f('warn', 'dns/ns-single'), [f('error', 'dns/ns-lookup-error')]],
];
for (const [name, old, now] of HELD) {
  test(`compare: ${name} is "could not re-check", not "fixed"`, () => {
    const r = compareReports(rep([old]), rep(now));
    assert.deepEqual(r.fixed, []);
    assert.deepEqual(ids(r.notChecked), [old.id]);
  });
}

test('compare: an error in one check does not hold findings of another', () => {
  const r = compareReports(rep([f('fail', 'spf/missing'), f('warn', 'dns/ns-single')]),
    rep([f('info', 'spf/record'), f('pass', 'dns/ns-ok'), f('error', 'dmarc/lookup-error'), f('error', 'dns/mx-lookup-error')]));
  assert.deepEqual(ids(r.fixed), ['spf/missing', 'dns/ns-single']);
  assert.deepEqual(r.notChecked, []);
});

test('compare: a lookup error that went away counts as resolved', () => {
  const r = compareReports(rep([f('error', 'dmarc/lookup-error')]), rep([f('pass', 'dmarc/policy-reject')]));
  assert.deepEqual(ids(r.fixed), ['dmarc/lookup-error']);
});

test('compare: a certificate that moves closer to expiry is not fixed', () => {
  for (const [a, b] of [['tls/expiring', 'tls/expiring-soon'], ['tls/expiring', 'tls/expired'], ['tls/expiring-soon', 'tls/expired']]) {
    const r = compareReports(rep([f('warn', a)]), rep([f('fail', b)]));
    assert.deepEqual([ids(r.fixed), ids(r.new)], [[], [b]]);
  }
});

test('compare: a renewed certificate that is still inside the 30 day window is progress, so it counts as fixed', () => {
  const r = compareReports(rep([f('fail', 'tls/expired')]), rep([f('warn', 'tls/expiring')]));
  assert.deepEqual(ids(r.fixed), ['tls/expired']);
});

test('compare: a narrower newer run does not mark the skipped checks as fixed', () => {
  const r = compareReports(rep([f('fail', 'tls/expired'), f('fail', 'spf/missing')]), rep([f('info', 'spf/record')]));
  assert.deepEqual([ids(r.fixed), ids(r.notChecked)], [['spf/missing'], ['tls/expired']]);
});

test('compare: the text names what could not be re-checked, only when there is something', () => {
  const held = formatComparison(compareReports(rep([f('fail', 'spf/missing')]), rep([f('error', 'spf/lookup-error')])));
  assert.match(held, /Fixed since the older report: 0/);
  assert.match(held, /Could not re-check: 1\n {2}a\.example {2}spf\/missing/);
  assert.match(held, /Result: 0 fixed, 1 new, 0 still open, 1 could not be re-checked/);
  assert.doesNotMatch(formatComparison(compareReports(rep([]), rep([]))), /re-check/);
});

test('compare: the exit code still reports the failed lookup', () => {
  assert.equal(compareExitCode(compareReports(rep([f('fail', 'spf/missing')]), rep([f('error', 'spf/lookup-error')]))), 2);
});

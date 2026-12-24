// Cases found by the second independent review.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareReports } from '../src/compare.mjs';
import { diffState } from '../src/action.mjs';
import { checkMail } from '../src/checks/mail.mjs';
import { evaluateHeaders } from '../src/checks/headers.mjs';
import { finding } from '../src/finding.mjs';

const f = (status, id, extra = {}) => finding(id.split('/')[0], status, extra.title ?? id, { id, ...extra });
const rep = (findings, domain = 'a.example') => ({ domain, checkedAt: 'x', findings });
const batch = (findings) => ({ checkedAt: 'x', domains: [{ domain: 'a.example', findings }] });
const ids = (list) => list.map((x) => x.id);

test('compare: a domain that is missing from the newer report was not checked', () => {
  const two = { checkedAt: 'x', domains: [rep([f('fail', 'spf/missing')]), rep([f('fail', 'dmarc/missing')], 'b.example')] };
  const r = compareReports(two, { checkedAt: 'y', domains: [rep([f('info', 'spf/record')])] });
  assert.deepEqual([ids(r.fixed), ids(r.notChecked)], [['spf/missing'], ['dmarc/missing']]);
});

test('compare: removing an optional record or file does not fix its findings', () => {
  for (const [old, now] of [['disclosure/expired', 'disclosure/missing'], ['mta-sts/mode-testing', 'mta-sts/missing'], ['tls-rpt/invalid-record', 'tls-rpt/missing']]) {
    const r = compareReports(rep([f('warn', old)]), rep([f('info', now)]));
    assert.deepEqual([ids(r.fixed), ids(r.notChecked)], [[], [old]]);
  }
});

test('headers: an HTTP error page is not judged, and holds the earlier findings', () => {
  const page = (status, headers = {}, url = 'https://a.example/') => evaluateHeaders({ url, status, headers });
  for (const status of [403, 429, 503]) assert.deepEqual(ids(page(status)), ['headers/response', 'headers/http-error']);
  const r = compareReports(rep(page(200)), rep(page(503, { 'content-security-policy': "default-src 'self'" })));
  assert.deepEqual(r.fixed, []);
  assert.ok(ids(r.notChecked).includes('headers/csp-missing'));
  assert.ok(ids(page(503, {}, 'http://a.example/')).includes('headers/not-https'));
});

test('mail: the domain TXT record is read once, so a failed read is always reported', async () => {
  let reads = 0;
  const lookupTxt = async (n) => {
    if (n !== 'a.example') return [];
    reads += 1;
    if (reads === 1) throw Object.assign(new Error('x'), { code: 'ETIMEOUT' });
    return [];
  };
  const deps = { lookupTxt, lookupMx: async () => [], lookupAddresses: async () => ({ a: [], aaaa: [] }), fetchPolicy: async () => ({}) };
  const r = await checkMail('a.example', { deps });
  assert.equal(reads, 1);
  assert.ok(ids(r).includes('spf/lookup-error'));
});

test('action: a DKIM failure is not held for ever once no selector is checked, but a failed lookup holds it', () => {
  const old = batch([f('fail', 'dkim/invalid-key', { key: 's1' })]);
  assert.deepEqual(diffState(old, batch([f('info', 'dkim/not-evaluated')])).open, []);
  assert.deepEqual(ids(diffState(old, batch([f('error', 'mx/lookup-error'), f('info', 'dkim/not-evaluated')])).open), ['dkim/invalid-key']);
});

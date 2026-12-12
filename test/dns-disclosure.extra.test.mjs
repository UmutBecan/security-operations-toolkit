import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateNs, evaluateCaa, checkMxReverse, checkDns } from '../src/checks/dns.mjs';
import { evaluateSecurityTxt, checkDisclosure } from '../src/checks/disclosure.mjs';

const ids = (fs) => fs.map((f) => f.id);
const NOW = new Date('2026-12-12T00:00:00Z');

test('ns: one server warns, two or more pass, duplicates and case are collapsed', () => {
  assert.deepEqual(ids(evaluateNs(['ns1.example.com'])), ['dns/ns-single']);
  assert.deepEqual(ids(evaluateNs(['NS1.example.com.', 'ns1.example.com'])), ['dns/ns-single']);
  assert.deepEqual(ids(evaluateNs(['ns1.example.com', 'ns2.example.net'])), ['dns/ns-ok']);
  assert.deepEqual(ids(evaluateNs([])), ['dns/ns-single']);
});

test('caa: missing is info (not a failure), present lists the issuers', () => {
  const none = evaluateCaa([]);
  assert.equal(none[0].status, 'info');
  const some = evaluateCaa([{ critical: 0, issue: 'letsencrypt.org' }, { critical: 0, issuewild: ';' }]);
  assert.equal(some[0].id, 'dns/caa-present');
  assert.match(some[0].detail, /letsencrypt\.org/);
  assert.match(some[0].detail, /none allowed/);
});

const fakeRev = (a, ptr) => ({
  resolve4: async (n) => { if (!(n in a)) { const e = new Error('x'); e.code = 'ENOTFOUND'; throw e; } return a[n]; },
  reverse: async (ip) => { if (!(ip in ptr)) { const e = new Error('x'); e.code = 'ENOTFOUND'; throw e; } return ptr[ip]; },
});

test('mx reverse DNS: ok, missing PTR, mismatch', async () => {
  const ok = await checkMxReverse('mx.example.com', fakeRev({ 'mx.example.com': ['192.0.2.1'], 'mail.example.com': ['192.0.2.1'] }, { '192.0.2.1': ['mail.example.com'] }));
  assert.equal(ok.status, 'ok');
  const none = await checkMxReverse('mx.example.com', fakeRev({ 'mx.example.com': ['192.0.2.1'] }, {}));
  assert.equal(none.status, 'no-ptr');
  const bad = await checkMxReverse('mx.example.com', fakeRev({ 'mx.example.com': ['192.0.2.1'], 'other.example.com': ['192.0.2.9'] }, { '192.0.2.1': ['other.example.com'] }));
  assert.equal(bad.status, 'mismatch');
});

test('checkDns: a failed lookup becomes an error finding and the other sections still run', async () => {
  const boom = Object.assign(new Error('timeout'), { code: 'ETIMEOUT' });
  const fs = await checkDns('example.com', { deps: {
    resolveNs: async () => { throw boom; },
    resolveCaa: async () => [],
    resolveMx: async () => [],
    resolve4: async () => [],
    reverse: async () => [],
  } });
  assert.ok(ids(fs).includes('dns/ns-lookup-error'));
  assert.ok(ids(fs).includes('dns/caa-missing'));
});

test('security.txt: missing, html error page, complete, expired, no contact', () => {
  assert.deepEqual(ids(evaluateSecurityTxt({ status: 404, contentType: 'text/html', text: 'nope' }, NOW)), ['disclosure/missing']);
  assert.deepEqual(ids(evaluateSecurityTxt({ status: 200, contentType: 'text/html', text: '<!DOCTYPE html><html>app shell</html>' }, NOW)), ['disclosure/missing']);
  const good = 'Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\n';
  assert.deepEqual(ids(evaluateSecurityTxt({ status: 200, contentType: 'text/plain; charset=utf-8', text: good }, NOW)), ['disclosure/ok']);
  assert.ok(ids(evaluateSecurityTxt({ status: 200, contentType: 'text/plain', text: 'Contact: mailto:a@example.com\nExpires: 2025-01-01T00:00:00Z' }, NOW)).includes('disclosure/expired'));
  assert.ok(ids(evaluateSecurityTxt({ status: 200, contentType: 'text/plain', text: 'Expires: 2027-01-01T00:00:00Z' }, NOW)).includes('disclosure/no-contact'));
  assert.ok(ids(evaluateSecurityTxt({ status: 200, contentType: 'text/html', text: good }, NOW)).includes('disclosure/content-type'));
});

test('checkDisclosure: a network failure is an error finding, not a throw', async () => {
  const fs = await checkDisclosure('example.com', { deps: { fetchSecurityTxt: async () => { throw Object.assign(new Error('x'), { code: 'ECONNREFUSED' }); } } });
  assert.deepEqual(ids(fs), ['disclosure/request-error']);
});

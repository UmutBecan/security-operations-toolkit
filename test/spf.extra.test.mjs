// SPF lookup counting through include: and redirect= (RFC 7208 section 4.6.4). Offline: every lookup is injected.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { walkSpf } from '../src/checks/spf.mjs';
import { checkMail, evaluateSpf } from '../src/checks/mail.mjs';
import { bulkSenderReadiness } from '../src/readiness.mjs';
import { RULES } from '../src/rules.mjs';

// zone: name -> { txt: [], mx: [], a: [] } or an Error to throw for every query of that name.
function fakeDns(zone) {
  const calls = [];
  const get = (kind, name) => {
    calls.push(`${kind} ${name}`);
    const z = zone[name];
    if (z instanceof Error) throw z;
    return z?.[kind] ?? [];
  };
  return {
    calls,
    deps: {
      lookupTxt: async (n) => get('txt', n),
      lookupMx: async (n) => get('mx', n),
      lookupAddresses: async (n) => ({ a: get('a', n), aaaa: [] }),
    },
  };
}
const spf = (record) => ({ txt: [record] });
const run = async (record, zone = {}) => {
  const { deps, calls } = fakeDns(zone);
  const walk = await walkSpf('example.com', record, deps);
  return { walk, calls, findings: evaluateSpf([record], walk) };
};
const by = (findings, id) => findings.find((f) => f.id === id);

test('SPF walk: terms inside include: are added to the total', async () => {
  const { walk, findings } = await run('v=spf1 mx include:a.test -all', {
    'example.com': { mx: [{ exchange: 'mx.test' }] },
    'a.test': spf('v=spf1 include:b.test a -all'),
    'b.test': spf('v=spf1 ip4:192.0.2.1 -all'),
  });
  assert.equal(walk.count, 4); // mx, include:a, include:b, a
  assert.match(by(findings, 'spf/lookup-count').title, /^4 DNS-querying terms/);
});

test('SPF walk: more than 10 across nested includes fails although the top level has 1', async () => {
  const inner = Array.from({ length: 10 }, (_, i) => `include:s${i}.test`).join(' ');
  const zone = { 'a.test': spf(`v=spf1 ${inner} -all`) };
  for (let i = 0; i < 10; i += 1) zone[`s${i}.test`] = spf('v=spf1 -all');
  const { findings } = await run('v=spf1 include:a.test -all', zone);
  const f = by(findings, 'spf/lookup-limit');
  assert.equal(f.status, 'fail');
  assert.match(f.title, /^11 DNS-querying terms/);
});

test('SPF walk: exactly 10 does not fail', async () => {
  const zone = {};
  for (let i = 0; i < 10; i += 1) zone[`s${i}.test`] = spf('v=spf1 -all');
  const { findings } = await run(`v=spf1 ${Object.keys(zone).map((n) => `include:${n}`).join(' ')} -all`, zone);
  assert.equal(by(findings, 'spf/lookup-limit'), undefined);
  assert.match(by(findings, 'spf/lookup-count').title, /^10 DNS-querying terms/);
});

test('SPF walk: redirect= is followed, and ignored when the record has "all" (section 6.1)', async () => {
  const zone = { 'r.test': spf('v=spf1 include:i.test -all'), 'i.test': spf('v=spf1 -all') };
  assert.equal((await run('v=spf1 redirect=r.test', zone)).walk.count, 2);
  const ignored = await run('v=spf1 -all redirect=r.test', zone);
  assert.equal(ignored.walk.count, 0);
  assert.deepEqual(ignored.calls, []);
});

test('SPF walk: terms after "all" are never evaluated, so they are not counted', async () => {
  assert.equal((await run('v=spf1 -all include:late.test')).walk.count, 0);
});

test('SPF walk: an include loop is "cannot tell", not a pass and not a fail', async () => {
  const { walk, findings } = await run('v=spf1 include:a.test -all', {
    'a.test': spf('v=spf1 include:example.com -all'),
  });
  assert.equal(walk.complete, false);
  const f = by(findings, 'spf/lookup-unknown');
  assert.equal(f.status, 'warn');
  assert.match(f.title, /^Cannot tell/);
  assert.match(f.detail, /loop/);
  assert.equal(by(findings, 'spf/lookup-count'), undefined);
  assert.equal(by(findings, 'spf/lookup-limit'), undefined);
});

test('SPF walk: the same include twice is not a loop and counts twice', async () => {
  const { walk } = await run('v=spf1 include:a.test include:a.test -all', { 'a.test': spf('v=spf1 -all') });
  assert.equal(walk.count, 2);
  assert.equal(walk.complete, true);
});

test('SPF walk: an include target without an SPF record is "cannot tell"', async () => {
  const { findings } = await run('v=spf1 include:gone.test -all');
  const f = by(findings, 'spf/lookup-unknown');
  assert.match(f.detail, /gone\.test has no SPF record/);
  assert.equal(f.status, 'warn');
});

test('SPF walk: a DNS error on a nested name is "cannot tell" and does not throw', async () => {
  const { findings } = await run('v=spf1 include:broken.test -all', {
    'broken.test': Object.assign(new Error('x'), { code: 'ESERVFAIL' }),
  });
  assert.match(by(findings, 'spf/lookup-unknown').detail, /ESERVFAIL/);
});

test('SPF walk: a macro in include: cannot be resolved and is reported, without a DNS query for it', async () => {
  const { findings, calls } = await run('v=spf1 include:%{d}.spf.test -all');
  const f = by(findings, 'spf/lookup-macro');
  assert.equal(f.status, 'info');
  assert.match(f.title, /^Cannot tell/);
  assert.match(f.detail, /macro/);
  assert.deepEqual(calls, []);
});

test('SPF walk: a macro in exists: still counts one term and leaves the total known', async () => {
  const { walk, calls } = await run('v=spf1 exists:%{i}.bl.test -all');
  assert.equal(walk.count, 1);
  assert.equal(walk.complete, true);
  assert.deepEqual(calls, []);
});

test('SPF walk: more than 2 void lookups is reported', async () => {
  const { walk, findings } = await run('v=spf1 a:n1.test mx:n2.test exists:n3.test -all');
  assert.equal(walk.voids, 3);
  assert.equal(by(findings, 'spf/void-lookups').status, 'warn');
  const two = await run('v=spf1 a:n1.test mx:n2.test/24 -all');
  assert.equal(two.walk.voids, 2);
  assert.equal(by(two.findings, 'spf/void-lookups'), undefined);
});

test('SPF walk: CIDR suffixes are not part of the queried name', async () => {
  const { calls } = await run('v=spf1 a/24 mx/24//64 a:h.test/32 -all', {});
  assert.deepEqual(calls, ['a example.com', 'mx example.com', 'a h.test']);
});

test('SPF walk: the number of DNS queries is bounded for a hostile chain', async () => {
  const deps = {
    lookupTxt: async (n) => [`v=spf1 include:x.${n} include:y.${n} -all`],
    lookupMx: async () => [],
    lookupAddresses: async () => ({ a: [], aaaa: [] }),
  };
  let n = 0;
  const walk = await walkSpf('example.com', 'v=spf1 include:a.test -all', { ...deps, lookupTxt: async (name) => { n += 1; return deps.lookupTxt(name); } });
  assert.ok(n <= 40, `queried ${n} names`);
  assert.ok(walk.count > 10);
  assert.equal(walk.complete, false);
  assert.ok(evaluateSpf(['v=spf1 include:a.test -all'], walk).some((f) => f.id === 'spf/lookup-limit' && /^At least/.test(f.title)));
});

test('checkMail counts through includes', async () => {
  const many = Array.from({ length: 11 }, (_, i) => `include:s${i}.test`).join(' ');
  const zone = { 'example.com': spf('v=spf1 include:a.test -all'), 'a.test': spf(`v=spf1 ${many} -all`) };
  for (let i = 0; i < 11; i += 1) zone[`s${i}.test`] = spf('v=spf1 -all');
  const { deps } = fakeDns(zone);
  const fs = await checkMail('example.com', { deps: { ...deps, fetchPolicy: async () => ({}) } });
  assert.equal(by(fs, 'spf/lookup-limit').status, 'fail');
});

test('readiness: an SPF record over the lookup limit is not reported as OK', () => {
  const item = (ids) => bulkSenderReadiness(ids.map((id) => ({ check: 'spf', id }))).items[0];
  assert.equal(item(['spf/record', 'spf/lookup-limit']).ok, false);
  assert.equal(item(['spf/record', 'spf/lookup-unknown']).ok, null);
  assert.equal(item(['spf/record', 'spf/lookup-macro']).ok, true);
});

test('SPF walk rule ids are catalogued', () => {
  for (const id of ['spf/lookup-unknown', 'spf/lookup-macro', 'spf/void-lookups']) assert.ok(RULES[id], id);
});

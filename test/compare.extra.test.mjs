import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareReports, compareExitCode, formatComparison, indexReport } from '../src/compare.mjs';
import { run } from '../src/cli.mjs';

const f = (id, status, title = id, key) => ({ check: id.split('/')[0], id, status, title, ...(key ? { key } : {}) });
const single = (domain, findings, checkedAt = '2026-12-01T00:00:00Z') => ({ domain, checkedAt, findings });

test('compare: fixed, new and still-open are told apart by domain + id + key', () => {
  const older = single('a.example', [f('spf/missing', 'fail'), f('dmarc/policy-none', 'warn'), f('tls/valid', 'pass')]);
  const newer = single('a.example', [f('spf/record', 'info'), f('dmarc/policy-none', 'warn', 'a reworded title'), f('headers/csp-missing', 'warn')], '2026-12-08T00:00:00Z');
  const r = compareReports(older, newer);
  assert.deepEqual(r.fixed.map((x) => x.id), ['spf/missing']);
  assert.deepEqual(r.new.map((x) => x.id), ['headers/csp-missing']);
  assert.deepEqual(r.stillOpen.map((x) => x.id), ['dmarc/policy-none']);
  assert.equal(compareExitCode(r), 0, 'a new warning alone does not fail');
});

test('compare: a new fail or error gives exit 2; fixing things never does', () => {
  const older = single('a.example', [f('spf/missing', 'fail')]);
  assert.equal(compareExitCode(compareReports(older, single('a.example', []))), 0);
  assert.equal(compareExitCode(compareReports(single('a.example', []), single('a.example', [f('dmarc/missing', 'fail')]))), 2);
});

test('compare: the key keeps several findings of one rule apart (one per DKIM selector)', () => {
  const older = single('a.example', [f('dkim/selector-not-found', 'warn', 'x', 's1'), f('dkim/selector-not-found', 'warn', 'x', 's2')]);
  const newer = single('a.example', [f('dkim/key-ok', 'pass', 'x', 's1'), f('dkim/selector-not-found', 'warn', 'x', 's2')]);
  const r = compareReports(older, newer);
  assert.equal(r.fixed.length, 1);
  assert.equal(r.fixed[0].key, 's1');
});

// Changed on purpose: a domain that is not in the newer report was not checked, so nothing shows that it was fixed.
test('compare: batch reports work, and a domain that disappears is not counted as fixed', () => {
  const older = { checkedAt: 'x', domains: [single('a.example', [f('spf/missing', 'fail')]), single('b.example', [f('dmarc/missing', 'fail')])] };
  const newer = { checkedAt: 'y', domains: [single('a.example', [])] };
  const r = compareReports(older, newer);
  assert.deepEqual(r.fixed.map((x) => x.domain), ['a.example']);
  assert.deepEqual(r.notChecked.map((x) => x.domain), ['b.example']);
});

test('compare: a file that is not a secops report is rejected', () => {
  assert.throws(() => indexReport({ hello: 1 }), /not a secops/);
});

test('compare: text output names the counts', () => {
  const t = formatComparison(compareReports(single('a.example', [f('spf/missing', 'fail')]), single('a.example', [])));
  assert.match(t, /Fixed since the older report: 1/);
  assert.match(t, /Result: 1 fixed, 0 new, 0 still open/);
});

test('CLI: secops compare reads two files, prints, and returns the exit code', async () => {
  const files = {
    'old.json': JSON.stringify(single('a.example', [f('spf/missing', 'fail')])),
    'new.json': JSON.stringify(single('a.example', [f('dmarc/missing', 'fail')])),
  };
  const lines = [];
  const code = await run(['compare', 'old.json', 'new.json'], { out: (l) => lines.push(l), err: () => {}, readFile: (n) => files[n] });
  assert.equal(code, 2);
  assert.match(lines.join('\n'), /New since the older report: 1/);
  const errs = [];
  assert.equal(await run(['compare', 'old.json'], { out: () => {}, err: (l) => errs.push(l), readFile: (n) => files[n] }), 1);
  assert.equal(await run(['compare', 'old.json', 'missing.json'], { out: () => {}, err: () => {}, readFile: (n) => { if (!files[n]) throw Object.assign(new Error('x'), { code: 'ENOENT' }); return files[n]; } }), 1);
});

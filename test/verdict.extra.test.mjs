// The text report starts with a short verdict and the problems to fix first. Offline: checks are injected.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { formatText, formatBatchText } from '../src/report.mjs';
import { finding } from '../src/finding.mjs';
import { run } from '../src/cli.mjs';

const f = (status, title, id, check = 'tls') => finding(check, status, title, { id });
const head = (text) => text.split('\n\n[')[0].split('\n');

test('verdict: action required comes first, fails are listed before warnings', () => {
  const lines = head(formatText('example.com', [f('warn', 'w1'), f('pass', 'p1'), f('fail', 'f1'), f('error', 'e1')]));
  assert.deepEqual(lines, [
    'Target: example.com',
    'Verdict: ACTION REQUIRED. 1 failed, 1 could not be checked, 1 warning.',
    'Fix first:',
    '  FAIL  [tls] f1',
    '  ERR   [tls] e1',
    '  WARN  [tls] w1',
  ]);
});

test('verdict: at most five problems are listed, every fail is counted', () => {
  const many = Array.from({ length: 7 }, (_, i) => f('warn', `w${i}`));
  const lines = head(formatText('example.com', many));
  assert.equal(lines[1], 'Verdict: REVIEW. 7 warnings.');
  assert.equal(lines.filter((l) => l.startsWith('  WARN')).length, 5);
  assert.equal(lines.at(-1), '  and 2 more below');
});

test('verdict: a clean result is one line with no list', () => {
  assert.deepEqual(head(formatText('example.com', [f('pass', 'p'), f('info', 'i')])), [
    'Target: example.com', 'Verdict: OK. No failures or warnings in the checks that ran.',
  ]);
});

test('verdict: a batch report starts with the domains that need work', () => {
  const text = formatBatchText([
    { domain: 'a.example', findings: [f('pass', 'p')] },
    { domain: 'b.example', findings: [f('fail', 'broken')] },
  ]);
  assert.deepEqual(text.split('\n').slice(0, 3), [
    'Verdict: ACTION REQUIRED. 2 domains, 1 failed.',
    'Fix first:',
    '  FAIL  b.example [tls] broken',
  ]);
});

const report = async (findings, extra = []) => {
  const out = [];
  await run(['tls', 'example.com', ...extra], { checks: { tls: async () => findings }, out: (s) => out.push(s), err: () => {} });
  return out.join('\n');
};

test('Next: line appears only when a certificate is expired or close to it', async () => {
  for (const id of ['tls/expired', 'tls/expiring-soon', 'tls/expiring']) {
    const text = await report([f('warn', 'x', id)]);
    assert.match(text.split('\n').at(-1), /^Next: .*korantix\.io/, id);
    assert.doesNotMatch(await report([f('warn', 'x', id)], ['--no-hint']), /korantix/);
  }
  assert.doesNotMatch(await report([f('fail', 'x', 'tls/untrusted')]), /korantix/);
});

test('JSON output has no verdict text', async () => {
  const body = JSON.parse(await report([f('fail', 'x', 'tls/expired')], ['--json']));
  assert.deepEqual(Object.keys(body), ['domain', 'checkedAt', 'summary', 'findings']);
});

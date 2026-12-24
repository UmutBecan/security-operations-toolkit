// The GitHub Action logic. Offline: the GitHub API, the checks and the file system are injected.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { diffState, syncIssue, previousRunId, summaryMarkdown, watch } from '../src/action.mjs';
import { finding } from '../src/finding.mjs';

const f = (status, id, extra = {}) => finding(id.split('/')[0], status, extra.title ?? id, { id, ...extra });
const report = (domains) => ({ checkedAt: '2026-01-01T00:00:00.000Z', domains: Object.entries(domains).map(([domain, findings]) => ({ domain, findings })) });
const keys = (list) => list.map((x) => `${x.domain} ${x.id}`);

function fakeApi(issues = []) {
  const calls = [];
  const api = async (method, path, body) => {
    calls.push({ method, path, body });
    if (method === 'GET') return issues;
    if (method === 'POST' && path.endsWith('/issues')) return { number: 7 };
    return {};
  };
  return { api, calls, writes: () => calls.filter((c) => c.method !== 'GET') };
}
const sync = (api, diff) => syncIssue({ api, repo: 'o/r', stateName: 's', diff, runUrl: 'https://example.com/run' });

test('diff: without a previous result every failure is new, warnings never are', () => {
  const d = diffState(null, report({ 'a.test': [f('fail', 'spf/missing'), f('warn', 'dmarc/no-rua'), f('error', 'tls/connect-error')] }));
  assert.deepEqual(keys(d.newSerious), ['a.test spf/missing']);
  assert.deepEqual(d.fixed, []);
});

test('diff: fixed, new and still open', () => {
  const before = report({ 'a.test': [f('fail', 'spf/missing'), f('fail', 'dmarc/missing')] });
  const after = report({ 'a.test': [f('fail', 'dmarc/missing'), f('fail', 'tls/expired')] });
  const d = diffState(before, after);
  assert.deepEqual(keys(d.newSerious), ['a.test tls/expired']);
  assert.deepEqual(keys(d.fixed), ['a.test spf/missing']);
  assert.deepEqual(keys(d.open), ['a.test tls/expired', 'a.test dmarc/missing']);
});

test('diff: a check that could not run does not report "fixed", and does not report "new" later', () => {
  const before = report({ 'a.test': [f('fail', 'dmarc/missing'), f('fail', 'tls/expired')] });
  const down = report({ 'a.test': [f('error', 'dmarc/lookup-error'), f('error', 'tls/connect-error')] });
  const d = diffState(before, down);
  assert.deepEqual([d.fixed, d.newSerious], [[], []]);
  const back = diffState(d.state, before);
  assert.deepEqual([back.fixed, back.newSerious], [[], []]);
});

test('diff: "cannot tell" results hold the old SPF and DKIM failures', () => {
  const before = report({ 'a.test': [f('fail', 'spf/lookup-limit'), f('fail', 'dkim/key-too-short', { key: 's1' })] });
  const after = report({ 'a.test': [f('warn', 'spf/lookup-unknown'), f('info', 'dkim/not-evaluated')] });
  assert.deepEqual(diffState(before, after).fixed, []);
});

test('diff: a certificate going from "expires soon" to "expired" is not a fix', () => {
  const d = diffState(report({ 'a.test': [f('fail', 'tls/expiring-soon')] }), report({ 'a.test': [f('fail', 'tls/expired')] }));
  assert.deepEqual(d.fixed, []);
  assert.deepEqual(keys(d.newSerious), ['a.test tls/expired']);
});

test('diff: a domain removed from the list is not "fixed"', () => {
  const d = diffState(report({ 'gone.test': [f('fail', 'spf/missing')] }), report({ 'a.test': [] }));
  assert.deepEqual(d.fixed, []);
});

const changes = (newSerious, fixed = [], open = newSerious) => ({ newSerious, fixed, open });
const item = { domain: 'a.test', id: 'spf/missing', check: 'spf', title: 'No SPF record found' };
const existing = (state = 'open') => [{ number: 3, state, body: '<!-- secops-watch:s -->\nold' }];

test('issue: nothing changed means no API call at all', async () => {
  const { api, calls } = fakeApi(existing());
  assert.equal(await sync(api, changes([], [], [item])), null);
  assert.deepEqual(calls, []);
});

test('issue: created once when something new and serious appears', async () => {
  const { api, writes } = fakeApi([]);
  assert.equal(await sync(api, changes([item])), 7);
  assert.equal(writes().length, 1);
  assert.match(writes()[0].body.body, /^<!-- secops-watch:s -->/);
  assert.match(writes()[0].body.body, /a\.test.*No SPF record found/);
});

test('issue: the existing one is updated and commented, never a second one', async () => {
  const { api, writes } = fakeApi(existing());
  assert.equal(await sync(api, changes([], [item], [])), 3);
  assert.deepEqual(writes().map((c) => `${c.method} ${c.path}`), ['PATCH /repos/o/r/issues/3', 'POST /repos/o/r/issues/3/comments']);
});

test('issue: a closed one is reopened for a new failure and left alone for a fix', async () => {
  const fix = fakeApi(existing('closed'));
  assert.equal(await sync(fix.api, changes([], [item], [])), null);
  assert.deepEqual(fix.writes(), []);
  const bad = fakeApi(existing('closed'));
  await sync(bad.api, changes([item]));
  assert.equal(bad.writes()[0].body.state, 'open');
});

test('issue: a fix with no issue yet creates nothing; pull requests are ignored', async () => {
  const { api, writes } = fakeApi([{ number: 1, pull_request: {}, body: '<!-- secops-watch:s -->' }]);
  assert.equal(await sync(api, changes([], [item], [])), null);
  assert.deepEqual(writes(), []);
});

test('issue text from DNS cannot mention people, link issues or add markup', async () => {
  const { api, writes } = fakeApi([]);
  await sync(api, changes([{ ...item, title: '@someone #12 <img> [x](https://evil.test)' }]));
  const { body } = writes()[0].body;
  assert.doesNotMatch(body, /@someone|#12|<img|https:\/\/evil/);
});

test('previous run: newest artifact from this branch of this repository, not this run', async () => {
  const art = (id, over = {}) => ({ expired: false, created_at: `2026-01-0${id}`, workflow_run: { id, head_branch: 'main', repository_id: 1, head_repository_id: 1, ...over } });
  const api = async () => ({
    artifacts: [art(1), art(2), art(3, { head_repository_id: 9 }), art(4, { head_branch: 'other' }), { ...art(5), expired: true }, art(6)],
  });
  assert.equal(await previousRunId({ api, repo: 'o/r', stateName: 's', runId: '6', branch: 'main' }), 2);
});

test('summary names what changed and what could not be checked', () => {
  const d = diffState(null, report({ 'a.test': [f('fail', 'spf/missing'), f('error', 'tls/connect-error')] }));
  const md = summaryMarkdown(d, { first: true, issue: 7 });
  assert.match(md, /New and serious: 1/);
  assert.match(md, /Could not check: 1/);
  assert.match(md, /#7/);
});

test('watch: end to end with injected checks, API and files', async () => {
  const files = new Map([['list.txt', 'a.test\n']]);
  const { api, writes } = fakeApi([]);
  const env = { SECOPS_FILE: 'list.txt', SECOPS_DOMAINS: 'b.test, a.test', SECOPS_STATE_DIR: '/s', SECOPS_STATE_NAME: 's', GITHUB_REPOSITORY: 'o/r' };
  const io = {
    read: (p) => { if (!files.has(p)) throw Object.assign(new Error('no'), { code: 'ENOENT' }); return files.get(p); },
    write: (p, t) => files.set(p, t),
  };
  const result = await watch(env, { api, io, checks: { tls: async (d) => [f(d === 'a.test' ? 'fail' : 'pass', d === 'a.test' ? 'tls/expired' : 'tls/valid')] } });
  assert.equal(result.issue, 7);
  assert.equal(result.newSerious, 1);
  assert.deepEqual(JSON.parse(files.get('/s/state.json')).domains.map((d) => d.domain), ['a.test', 'b.test']);
  assert.equal(writes().length, 1);
});

test('watch: the state is not saved when the issue cannot be written', async () => {
  const written = [];
  const io = { read: () => { throw Object.assign(new Error('no'), { code: 'ENOENT' }); }, write: (p) => written.push(p) };
  const api = async () => { throw new Error('403'); };
  const env = { SECOPS_DOMAINS: 'a.test', SECOPS_STATE_DIR: '/s', SECOPS_STATE_NAME: 's', GITHUB_REPOSITORY: 'o/r' };
  await assert.rejects(watch(env, { api, io, checks: { tls: async () => [f('fail', 'tls/expired')] } }), /403/);
  assert.deepEqual(written, []);
});

test('watch: no domains, or an invalid one, is an error', async () => {
  const io = { read: () => '', write: () => {} };
  await assert.rejects(watch({ SECOPS_STATE_NAME: 's' }, { io }), /"domains" or "file"/);
  await assert.rejects(watch({ SECOPS_STATE_NAME: 's', SECOPS_DOMAINS: 'https://x' }, { io, checks: {} }), /invalid/i);
});

test('action.yml: actions are pinned, and no input is interpolated into a script', () => {
  const yml = readFileSync(new URL('../action.yml', import.meta.url), 'utf8');
  const uses = yml.split('\n').filter((l) => /^\s*(-\s+)?uses:/.test(l));
  assert.equal(uses.length, 2);
  for (const l of uses) assert.match(l, /uses: actions\/(up|down)load-artifact@[0-9a-f]{40} # v[\d.]+$/);
  const runs = yml.split('\n').filter((l) => /^\s*run:/.test(l));
  assert.ok(runs.length > 0);
  for (const l of runs) assert.match(l, /run: node "\$GITHUB_ACTION_PATH\/bin\/secops-action\.mjs" (find|watch)$/);
  assert.doesNotMatch(yml, /npx/);
});

test('example workflow: a placeholder pin says that it is one', () => {
  const yml = readFileSync(new URL('../examples/github-actions/weekly-watch.yml', import.meta.url), 'utf8');
  if (yml.includes('0'.repeat(40))) assert.match(yml, /NOT READY TO COPY AS IS/);
});

// The job summary must survive an issue that cannot be written. Offline: API, checks and files are injected.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { watch } from '../src/action.mjs';
import { finding } from '../src/finding.mjs';

test('watch: when the issue cannot be written, the error carries the job summary and no state is saved', async () => {
  const written = [];
  const io = { read: () => { throw Object.assign(new Error('no'), { code: 'ENOENT' }); }, write: (p) => written.push(p) };
  const api = async (method) => {
    if (method === 'GET') return [];
    throw new Error('GitHub API POST /repos/o/r/issues returned 403');
  };
  const env = { SECOPS_DOMAINS: 'a.test', SECOPS_STATE_DIR: '/s', SECOPS_STATE_NAME: 's', GITHUB_REPOSITORY: 'o/r' };
  const checks = { tls: async () => [finding('tls', 'fail', 'Certificate expired', { id: 'tls/expired' })] };
  const error = await watch(env, { api, io, checks }).then(() => assert.fail('expected a rejection'), (e) => e);
  assert.match(error.message, /returned 403/);
  assert.match(error.summary, /Issue could not be written: .*returned 403/);
  assert.match(error.summary, /New and serious: 1/);
  assert.match(error.summary, /a\.test.*Certificate expired/);
  assert.doesNotMatch(error.summary, /No issue was created or changed/);
  assert.deepEqual(written, []);
});

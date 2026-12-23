// The package is not on npm: text shown to a first-time user must be a command that works without an install.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { initProject } from '../src/project.mjs';
import { RUN_COMMAND } from '../src/meta.mjs';

const files = new Map();
initProject({ exists: () => false, write: (p, t) => files.set(p, t), mkdir: () => {} });

test('the run command is the npx form of this repository', () => {
  assert.equal(RUN_COMMAND, 'npx github:UmutBecan/security-operations-toolkit');
});

test('domains.txt tells the user a command that works without an install', () => {
  assert.ok(files.get('domains.txt').includes(`${RUN_COMMAND} run`));
  assert.doesNotMatch(files.get('domains.txt'), /run:\s+secops/);
});

test('README command blocks never start a line with a bare "secops"', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  const blocks = readme.match(/```bash\r?\n[\s\S]*?```/g);
  assert.ok(blocks.length > 0);
  assert.deepEqual(blocks.flatMap((b) => b.split(/\r?\n/)).filter((l) => /^secops\b/.test(l)), []);
});

test('the generated workflow uses a supported Node.js line', () => {
  assert.match(files.get('.github/workflows/secops-weekly.yml'), /node-version: 24\b/);
});

// The commands that readers copy must name the version in package.json.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = (name) => readFileSync(new URL(`../${name}`, import.meta.url), 'utf8');
const { version } = JSON.parse(read('package.json'));

test('README, usage page and example workflows name the current version', () => {
  for (const name of ['README.md', 'docs/usage.md', 'examples/github-actions/code-scanning.yml', 'examples/github-actions/domain-check.yml']) {
    const found = [...read(name).matchAll(/security-operations-toolkit(?:#v|\/archive\/refs\/tags\/v)(\d+\.\d+\.\d+)/g)].map((m) => m[1]);
    assert.ok(found.length > 0, name);
    for (const v of found) assert.equal(v, version, name);
  }
});

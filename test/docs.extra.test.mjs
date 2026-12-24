// Documentation rules: relative links resolve, and nothing tells a reader to run the npm package "secops".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const pages = ['README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md',
  ...readdirSync(new URL('docs/', root)).filter((n) => n.endsWith('.md')).map((n) => `docs/${n}`)];

test('relative links and images in the documentation exist', () => {
  const missing = [];
  for (const page of pages) {
    const text = readFileSync(new URL(page, root), 'utf8');
    for (const [, target] of text.matchAll(/(?:\]\(|(?:src|srcset)=")([^)"#\s]+)/g)) {
      if (!/^[a-z]+:/i.test(target) && !existsSync(new URL(target, new URL(page, root)))) missing.push(`${page}: ${target}`);
    }
  }
  assert.deepEqual(missing, []);
});

test('no page tells the reader to run "npx secops"', () => {
  for (const page of pages) assert.doesNotMatch(readFileSync(new URL(page, root), 'utf8'), /npx (--yes )?secops\b/, page);
});

test('the README stays short', () => {
  assert.ok(readFileSync(new URL('README.md', root), 'utf8').split(/\s+/).length <= 900);
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/cli.mjs';
import { finding } from '../src/finding.mjs';
import { formatHtml, htmlEscape } from '../src/html.mjs';
import { initProject, previousReportName, reportStamp } from '../src/project.mjs';

// In-memory file system so nothing touches the disk.
function memFs(initial = {}) {
  const files = new Map(Object.entries(initial));
  return {
    files,
    exists: (p) => files.has(p),
    write: (p, t) => files.set(p, t),
    mkdir: () => {},
    listDir: (dir) => [...files.keys()].filter((k) => k.startsWith(`${dir}/`)).map((k) => k.slice(dir.length + 1)),
    readFile: (p) => { if (!files.has(p)) throw Object.assign(new Error('nope'), { code: 'ENOENT' }); return files.get(p); },
  };
}
const checksWith = (status) => ({
  mail: async () => [finding('mail', status, 'SPF problem', { id: 'spf/missing' })],
});
async function invoke(args, fs, status = 'pass') {
  const out = []; const err = [];
  const code = await run(args, { checks: checksWith(status), out: (s) => out.push(s), err: (s) => err.push(s), readFile: fs.readFile, fs });
  return { code, out: out.join('\n'), err: err.join('\n') };
}

test('init: creates domains.txt and the weekly workflow, and never overwrites', async () => {
  const fs = memFs({ 'domains.txt': 'mine.example\n' });
  const r = await invoke(['init'], fs);
  assert.equal(r.code, 0);
  assert.equal(fs.files.get('domains.txt'), 'mine.example\n');
  assert.ok(fs.files.has('.github/workflows/secops-weekly.yml'));
  assert.match(r.out, /kept existing domains\.txt/);
  assert.match(r.out, /secops run/);
});

test('init: rejects extra arguments', async () => {
  const r = await invoke(['init', 'x'], memFs());
  assert.equal(r.code, 1);
});

test('run: first run writes json, html and sarif and says there is nothing to compare', async () => {
  const fs = memFs({ 'domains.txt': 'a.example\n' });
  const r = await invoke(['run'], fs, 'fail');
  assert.equal(r.code, 2);
  const names = [...fs.files.keys()].filter((k) => k.startsWith('reports/'));
  assert.ok(names.some((n) => /reports\/\d{4}(-\d\d){5}\.json$/.test(n)));
  assert.ok(names.includes('reports/latest.html'));
  assert.ok(names.includes('reports/latest.sarif'));
  assert.match(r.out, /First run for this folder/);
});

test('run: second run compares with the previous report and --no-fail forces exit 0', async () => {
  const fs = memFs({
    'domains.txt': 'a.example\n',
    'reports/2020-01-01-00-00-00.json': JSON.stringify({
      checkedAt: '2020-01-01T00:00:00.000Z',
      domains: [{ domain: 'a.example', findings: [{ id: 'spf/missing', status: 'fail', title: 'old' }] }],
    }),
  });
  const r = await invoke(['run', '--no-fail'], fs, 'pass');
  assert.equal(r.code, 0);
  assert.match(r.out, /Compared 2020-01-01/);
});

test('run: needs domains.txt and accepts no arguments', async () => {
  const none = await invoke(['run'], memFs());
  assert.equal(none.code, 1);
  assert.match(none.err, /cannot read domains\.txt/);
  const extra = await invoke(['run', 'a.example'], memFs({ 'domains.txt': 'a.example\n' }));
  assert.equal(extra.code, 1);
});

test('html: escapes attacker-controlled text and has no script or external resource', () => {
  const evil = '<script>alert(1)</script><img src=x onerror=alert(1)>';
  const html = formatHtml([{ domain: 'a.example', findings: [finding('mail', 'warn', evil, { id: 'spf/x', detail: '"q" & <b>' })] }]);
  assert.ok(!html.includes('<script'));
  assert.ok(!/<img/i.test(html));
  assert.ok(!/<[a-z][^>]*\s(src|href|on\w+)=/i.test(html), 'no real tag may carry src, href or an event handler');
  assert.ok(!/<link|<iframe|<object|<embed/i.test(html));
  assert.match(html, /&lt;script&gt;/);
  assert.equal(htmlEscape(`<"'&>`), '&lt;&quot;&#39;&amp;&gt;');
});

test('html: --format html prints the report', async () => {
  const fs = memFs();
  const r = await invoke(['a.example', '--format', 'html'], fs, 'pass');
  assert.match(r.out, /^<!doctype html>/);
});

test('project helpers: stamp and previous-report selection', () => {
  assert.equal(reportStamp('2026-12-12T06:30:15.123Z'), '2026-12-12-06-30-15');
  const names = ['2026-01-01-00-00-00.json', '2026-02-01-00-00-00.json', 'latest.html', '2026-03-01-00-00-00.json'];
  assert.equal(previousReportName(names, '2026-03-01-00-00-00.json'), '2026-02-01-00-00-00.json');
  assert.equal(previousReportName(names, '2025-01-01-00-00-00.json'), undefined);
  const fs = memFs();
  assert.deepEqual(initProject(fs).skipped, []);
});

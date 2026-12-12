// "New engagement in two commands": `secops init` writes a starter folder, `secops run` checks the listed domains,
// saves a dated JSON and HTML report, and compares it with the previous run so the owner sees what was fixed
// and what is new without reading anything. All file access is injected so this stays testable offline.
import { compareReports, formatComparison } from './compare.mjs';

export const DOMAINS_FILE = 'domains.txt';
export const REPORTS_DIR = 'reports';

const DOMAINS_TEMPLATE = `# One domain per line. Lines starting with "#" are ignored.
# Replace the example below with the customer's domains, then run:  secops run
example.com
`;

const WORKFLOW_TEMPLATE = `# Weekly check of the domains in domains.txt. Findings land in the Security tab; the HTML report is an artifact.
name: secops-weekly
on:
  schedule:
    - cron: '0 6 * * 1'
  workflow_dispatch:
permissions:
  contents: read
  security-events: write
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npx --yes github:UmutBecan/security-operations-toolkit run --no-fail
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: reports/latest.sarif
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: secops-report
          path: reports/latest.html
`;

// deps: { exists(path), write(path, text), mkdir(path) }. Never overwrites an existing file.
export function initProject({ exists, write, mkdir }) {
  const created = [];
  const skipped = [];
  const put = (path, text) => { if (exists(path)) skipped.push(path); else { write(path, text); created.push(path); } };
  put(DOMAINS_FILE, DOMAINS_TEMPLATE);
  mkdir(REPORTS_DIR);
  put('.github/workflows/secops-weekly.yml', WORKFLOW_TEMPLATE);
  return { created, skipped };
}

export function reportStamp(isoDate) {
  return isoDate.slice(0, 19).replace(/[:T]/g, '-');
}

// Finds the newest earlier JSON report in the reports folder. listDir(path) returns file names.
export function previousReportName(names, currentName) {
  return names.filter((n) => /^\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}\.json$/.test(n) && n < currentName).sort().pop();
}

// Saves the reports and returns the comparison text (or null when there is no earlier run).
export function saveRun({ body, html, sarif, checkedAt }, { write, listDir, readFile }) {
  const stamp = reportStamp(checkedAt);
  const jsonName = `${stamp}.json`;
  const prev = previousReportName(listDir(REPORTS_DIR), jsonName);
  write(`${REPORTS_DIR}/${jsonName}`, JSON.stringify(body, null, 2));
  write(`${REPORTS_DIR}/${stamp}.html`, html);
  write(`${REPORTS_DIR}/latest.html`, html);
  write(`${REPORTS_DIR}/latest.sarif`, sarif);
  let comparison = null;
  if (prev) {
    try { comparison = formatComparison(compareReports(JSON.parse(readFile(`${REPORTS_DIR}/${prev}`)), body)); } catch { comparison = null; }
  }
  return { jsonName, previous: prev ?? null, comparison };
}

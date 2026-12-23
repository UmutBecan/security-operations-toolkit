// "New engagement in two commands": `secops init` writes a starter folder, `secops run` checks the listed domains,
// saves a dated JSON and HTML report, and compares it with the previous run so the owner sees what was fixed
// and what is new without reading anything. All file access is injected so this stays testable offline.
import { compareReports, formatComparison } from './compare.mjs';
import { RUN_COMMAND, VERSION } from './meta.mjs';

export const DOMAINS_FILE = 'domains.txt';
export const REPORTS_DIR = 'reports';

const DOMAINS_TEMPLATE = `# One domain per line. Lines starting with "#" are ignored.
# Replace the example below with the customer's domains, then run:  ${RUN_COMMAND} run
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
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
        with:
          persist-credentials: false
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 24
      - run: npx --yes github:UmutBecan/security-operations-toolkit#v${VERSION} run --no-fail
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        if: always()
        with:
          sarif_file: reports/latest.sarif
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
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

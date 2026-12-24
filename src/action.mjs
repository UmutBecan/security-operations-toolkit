// Logic of the GitHub Action (action.yml): check domains, compare failures with the previous run, write a job
// summary, and keep one issue up to date. The GitHub API, the checks and file access are injectable.
import { run } from './cli.mjs';
import { compareReports } from './compare.mjs';
import { mdEscape } from './markdown.mjs';

const STATE_FILE = 'state.json';
const MAIL_CHECKS = new Set(['mx', 'spf', 'dmarc', 'mta-sts', 'tls-rpt', 'dkim']);
const MAX_ROWS = 100;
const ZWSP = '\u200b';

// Only "fail" opens or updates the issue. "error" means "could not check" and would flap with every DNS timeout.
const failures = (report) => ({
  checkedAt: report?.checkedAt,
  domains: (report?.domains ?? []).map((d) => ({ domain: d.domain, findings: d.findings.filter((f) => f.status === 'fail') })),
});

// True when the new result cannot show whether an old failure still exists.
function cannotTell(old, findings) {
  const has = (id) => findings.some((f) => f.id === id);
  if (findings.some((f) => f.status === 'error' && (f.check === old.check || (f.check === 'mail' && MAIL_CHECKS.has(old.check))))) return true;
  if (old.id === 'spf/lookup-limit') return has('spf/lookup-unknown') || has('spf/lookup-macro');
  if (old.check === 'dkim') return has('dkim/not-evaluated');
  return false;
}

// previous: the saved state of the last run, or null. current: a --json batch report.
export function diffState(previous, current) {
  const listed = new Map(current.domains.map((d) => [d.domain, d.findings]));
  const before = failures(previous);
  // A domain that left the list was not fixed.
  before.domains = before.domains.filter((d) => listed.has(d.domain));
  const diff = compareReports(before, failures(current));
  const held = diff.fixed.filter((f) => cannotTell(f, listed.get(f.domain)));
  const superseded = (f) => f.id === 'tls/expiring-soon' && listed.get(f.domain).some((x) => x.id === 'tls/expired');
  const fixed = diff.fixed.filter((f) => !held.includes(f) && !superseded(f));
  const state = {
    checkedAt: current.checkedAt,
    domains: current.domains.map((d) => ({
      domain: d.domain,
      findings: [...d.findings, ...held.filter((h) => h.domain === d.domain).map(({ domain, ...f }) => f)],
    })),
  };
  const unchecked = current.domains.flatMap((d) => d.findings.filter((f) => f.status === 'error').map((f) => ({ domain: d.domain, ...f })));
  return { newSerious: diff.new, fixed, open: [...diff.new, ...diff.stillOpen, ...held], unchecked, state };
}

// Finding titles can carry text from DNS or HTTP. Escape markdown, and stop mentions, issue links and URLs.
const safe = (s) => mdEscape(s).replace(/@/g, `@${ZWSP}`).replace(/#(?=\d)/g, `#${ZWSP}`).replace(/:\/\//g, `:${ZWSP}//`);

function section(title, list) {
  const lines = [`### ${title}: ${list.length}`, ''];
  for (const f of list.slice(0, MAX_ROWS)) lines.push(`- **${safe(f.domain)}** \`${f.id}\`: ${safe(f.title)}`);
  if (list.length > MAX_ROWS) lines.push(`- and ${list.length - MAX_ROWS} more`);
  lines.push('');
  return lines.join('\n');
}

export function summaryMarkdown(diff, { first, issue, issueError }) {
  let issueLine = issue ? `Issue updated: #${issue}` : 'No issue was created or changed.';
  if (issueError) issueLine = `Issue could not be written: ${safe(issueError)}. This result was not saved.`;
  return [
    '## Domain watch',
    '',
    first ? 'No previous result was found, so every failure counts as new.' : 'Compared with the previous run.',
    issueLine,
    '',
    section('New and serious', diff.newSerious),
    section('Fixed', diff.fixed),
    section('Open failures', diff.open),
    section('Could not check', diff.unchecked ?? []),
  ].join('\n');
}

const marker = (stateName) => `<!-- secops-watch:${stateName} -->`;

// The issue opened by this action for this state name, open or closed.
async function findIssue(api, repo, stateName) {
  for (let page = 1; page <= 10; page += 1) {
    const list = await api('GET', `/repos/${repo}/issues?state=all&creator=github-actions%5Bbot%5D&per_page=100&page=${page}`);
    const hit = list.find((i) => !i.pull_request && i.body?.startsWith(marker(stateName)));
    if (hit || list.length < 100) return hit;
  }
  return undefined;
}

// One issue per state name. Touched only when a serious failure appears or goes away. Returns its number or null.
export async function syncIssue({ api, repo, stateName, diff, runUrl }) {
  if (diff.newSerious.length === 0 && diff.fixed.length === 0) return null;
  const issue = await findIssue(api, repo, stateName);
  if (diff.newSerious.length === 0 && (!issue || issue.state === 'closed')) return null;
  const body = [marker(stateName), 'This issue is kept up to date by the domain watch workflow.', '',
    section('Open failures', diff.open), `Last change: ${runUrl}`].join('\n');
  if (!issue) {
    const created = await api('POST', `/repos/${repo}/issues`, { title: `Domain watch: failures found (${stateName})`, body });
    return created.number;
  }
  await api('PATCH', `/repos/${repo}/issues/${issue.number}`, { body, ...(issue.state === 'closed' ? { state: 'open' } : {}) });
  await api('POST', `/repos/${repo}/issues/${issue.number}/comments`, {
    body: [section('New and serious', diff.newSerious), section('Fixed', diff.fixed), `Run: ${runUrl}`].join('\n'),
  });
  return issue.number;
}

// The run that saved the newest state. Artifacts from forks and other branches are ignored.
export async function previousRunId({ api, repo, stateName, runId, branch }) {
  const { artifacts } = await api('GET', `/repos/${repo}/actions/artifacts?name=${encodeURIComponent(stateName)}&per_page=100`);
  return artifacts
    .filter((a) => !a.expired && a.workflow_run && String(a.workflow_run.id) !== String(runId)
      && a.workflow_run.head_branch === branch && a.workflow_run.head_repository_id === a.workflow_run.repository_id)
    .sort((a, b) => b.created_at.localeCompare(a.created_at))[0]?.workflow_run.id;
}

export function githubApi(vars, fetchImpl = fetch) {
  return async (method, path, body) => {
    const res = await fetchImpl(`${vars.GITHUB_API_URL || 'https://api.github.com'}${path}`, {
      method,
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${vars.SECOPS_TOKEN}`,
        'x-github-api-version': '2022-11-28',
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(30_000),
    });
    if (!res.ok) throw new Error(`GitHub API ${method} ${path.split('?')[0]} returned ${res.status}`);
    return res.json();
  };
}

export function checkStateName(name) {
  if (!/^[A-Za-z0-9._-]{1,100}$/.test(name ?? '')) throw new Error('state-name may hold letters, digits, ".", "_" and "-" only');
  return name;
}

async function checkDomains(vars, io, checks) {
  const fromInput = (vars.SECOPS_DOMAINS ?? '').split(/[\s,]+/).filter(Boolean).join('\n');
  if (!fromInput && !vars.SECOPS_FILE) throw new Error('set the "domains" or "file" input');
  const fromFile = vars.SECOPS_FILE ? io.read(vars.SECOPS_FILE) : '';
  const list = `${fromFile}\n${fromInput}`;
  const argv = ['all', '--file', '-', '--format', 'json'];
  if (vars.SECOPS_DKIM_SELECTOR) argv.push(`--dkim-selector=${vars.SECOPS_DKIM_SELECTOR}`);
  const out = [];
  const errors = [];
  const code = await run(argv, {
    readFile: () => list, out: (s) => out.push(s), err: (s) => errors.push(s), ...(checks ? { checks } : {}),
  });
  if (code === 1) throw new Error(errors.join('\n'));
  return JSON.parse(out.join('\n'));
}

// io: { read(path), write(path, text) }. The state is written last, so a failed run is compared again next time.
// If the issue cannot be written, the thrown error carries the job summary so the results are not lost.
export async function watch(vars, { api = githubApi(vars), io, checks } = {}) {
  const stateName = checkStateName(vars.SECOPS_STATE_NAME);
  const current = await checkDomains(vars, io, checks);
  const statePath = `${vars.SECOPS_STATE_DIR}/${STATE_FILE}`;
  let previous = null;
  try { previous = JSON.parse(io.read(statePath)); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  const diff = diffState(previous, current);
  const runUrl = `${vars.GITHUB_SERVER_URL}/${vars.GITHUB_REPOSITORY}/actions/runs/${vars.GITHUB_RUN_ID}`;
  let issue;
  try {
    issue = await syncIssue({ api, repo: vars.GITHUB_REPOSITORY, stateName, diff, runUrl });
  } catch (e) {
    e.summary = summaryMarkdown(diff, { first: !previous, issueError: e.message });
    throw e;
  }
  const summary = summaryMarkdown(diff, { first: !previous, issue });
  io.write(statePath, JSON.stringify(diff.state));
  return { issue, summary, newSerious: diff.newSerious.length, fixed: diff.fixed.length };
}

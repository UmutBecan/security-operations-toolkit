#!/usr/bin/env node
// Entry point of action.yml: "find" looks up the previous run, "watch" runs the checks.
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { checkStateName, githubApi, previousRunId, watch } from '../src/action.mjs';

const vars = process.env;
const output = (name, value) => appendFileSync(vars.GITHUB_OUTPUT, `${name}=${value}\n`);

try {
  if (process.argv[2] === 'find') {
    const id = await previousRunId({
      api: githubApi(vars), repo: vars.GITHUB_REPOSITORY, stateName: checkStateName(vars.SECOPS_STATE_NAME),
      runId: vars.GITHUB_RUN_ID, branch: vars.GITHUB_REF_NAME,
    });
    output('run-id', id ?? '');
  } else if (process.argv[2] === 'watch') {
    const result = await watch(vars, {
      io: {
        read: (p) => readFileSync(p, 'utf8'),
        write: (p, t) => { mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, t, 'utf8'); },
      },
    });
    appendFileSync(vars.GITHUB_STEP_SUMMARY, `${result.summary}\n`);
    output('new', result.newSerious);
    output('fixed', result.fixed);
    output('issue', result.issue ?? '');
  } else {
    throw new Error('expected "find" or "watch"');
  }
} catch (e) {
  if (e.summary) appendFileSync(vars.GITHUB_STEP_SUMMARY, `${e.summary}\n`);
  console.error(`error: ${e.message}`);
  process.exitCode = 1;
}

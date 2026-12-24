# GitHub Action

[action.yml](../action.yml) checks your domains, compares the result with the last run and keeps one issue.

Status: no release contains the action yet, and it has not been run on GitHub. Its logic has unit tests, and the
entry point was run locally against a stand-in for the GitHub API.

Example: [examples/github-actions/weekly-watch.yml](../examples/github-actions/weekly-watch.yml). Replace the
placeholder pin with the commit SHA of a release that has `action.yml`.

The action runs the toolkit from its own checkout; it downloads no package. It needs Node.js 20 or later on the
runner. It uses `actions/download-artifact` and `actions/upload-artifact`, pinned to commit SHAs.

## Inputs and outputs

| Input | Meaning |
|---|---|
| `domains` | Domains separated by spaces, commas or new lines. |
| `file` | A file with one domain per line. Run `actions/checkout` first. |
| `dkim-selector` | DKIM selectors to check, comma separated. |
| `state-name` | Name of the saved result (default `secops-watch-state`). Use a different one in each workflow. |

Set `domains`, `file` or both. An invalid domain stops the run.

Outputs: `new` and `fixed` (counts of failures) and `issue` (number, or empty).

Permissions: `issues: write` for the issue, `actions: read` to find the last result, and `contents: read` if you check
out a domain list.

## What opens or changes the issue

- Only findings with status `fail` count. Warnings appear in the text and JSON reports, not in the issue.
- A check that could not run (`error`) is listed under "Could not check" in the job summary. It does not open the
  issue, and it does not mark an earlier failure as fixed.
- A new failure creates the issue, or reopens and updates it.
- A fixed failure updates an open issue. It does not create one, and it leaves a closed one alone.
- If nothing changed, the issue is not touched. The action never closes it.
- On the first run every failure is new.
- A domain you remove from the list is not reported as fixed. The same goes for a DKIM selector that is no longer checked.

The job summary is written whenever the checks ran, also when the issue cannot be written. The job does not fail
because of findings.

## Where the last result is kept, and why

In a workflow artifact named after `state-name`.

- It needs no write access to your code, unlike a commit to the repository.
- It is kept longer than the Actions cache, which GitHub removes after 7 days without use. That is too close for a
  weekly schedule.
- The issue body cannot hold it, because there may be no issue yet.

Artifacts expire (90 days by default; your repository settings can change that). After that, or after you delete the
artifact, the next run counts every failure as new and updates the same issue. Only artifacts from the same branch of
your repository are used.

If the issue cannot be written, the job summary says so, the job fails and nothing is saved, so the next run reports
the change again.

## Privacy

The issue, the job summary and the artifact list what is wrong with your domains. In a public repository anyone can
read them. Use a private repository.

The action finds its issue among issues opened by `github-actions[bot]` with a hidden marker. It uses the workflow's
own `GITHUB_TOKEN`; there is no token input.

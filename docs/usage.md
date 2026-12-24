# Usage

The commands below run from a clone. Without one, replace `node bin/secops.mjs` with
`npx github:UmutBecan/security-operations-toolkit`. To keep results stable, pin a release tag by adding `#<tag>`
to that address. That form needs Git; without Git use
`npx https://github.com/UmutBecan/security-operations-toolkit/archive/refs/tags/v1.4.0.tar.gz`.
The package is not on npm, and the npm name `secops` belongs to someone else.

```bash
node bin/secops.mjs example.com                  # every check
node bin/secops.mjs mail example.com             # or: tls, headers, dns, disclosure
node bin/secops.mjs mail example.com --dkim-selector s1,selector2
node bin/secops.mjs all --file domains.txt
node bin/secops.mjs all example.com --format markdown
node bin/secops.mjs init                         # domains.txt and a weekly workflow in this folder
node bin/secops.mjs run                          # check domains.txt, save dated reports, show what changed
node bin/secops.mjs compare old.json new.json    # fixed, new, still open
node bin/secops.mjs --help
```

| Option | Meaning |
|---|---|
| `--format <f>` | `text` (default), `json`, `sarif`, `markdown` or `html`. `--json` is short for `--format json`. |
| `--file <path>` | One domain per line. `#` starts a comment, duplicates are removed, `-` reads stdin. |
| `--concurrency <n>` | Domains checked in parallel (default 4, max 16). |
| `--skip-invalid` | With `--file`: warn about invalid lines and go on. By default the run stops with exit `1`. |
| `--dkim-selector s1,s2` | Also check `<selector>._domainkey.<domain>`. |
| `--no-fail` | With `run`: exit `0` even when findings fail. |
| `--no-hint` | Omit the `Next:` line. That line appears only when a certificate is expired or close to expiry. |

| Exit code | Meaning |
|---|---|
| `0` | No `fail` or `error` findings |
| `1` | Wrong arguments or an invalid domain |
| `2` | At least one `fail` or `error` finding |

## Text report

The first lines give the verdict (`ACTION REQUIRED`, `REVIEW`, `CANNOT TELL` or `OK`) and up to five problems,
failures first. `CANNOT TELL` means nothing failed or warned, but a macro hides the SPF lookup total. It does not
change the exit code.
Every finding follows below with its detail and remediation.

The mail check also answers "bulk-sender readiness": `READY`, `NOT READY` or `CANNOT TELL`. Google, Yahoo and
Outlook ask senders above about 5,000 messages a day for SPF, DKIM and a DMARC record. Alignment, sending volume,
complaint rate, one-click unsubscribe and reverse DNS are not checked.

DKIM cannot be listed from DNS. The tool tries the default selectors of Microsoft 365, Google Workspace and Yandex 360
when the MX or SPF records name them. If they are not found it says `CANNOT TELL`; pass `--dkim-selector` to check yours.

## Lists of domains

`domains.txt` (see [examples/domains.example.txt](../examples/domains.example.txt)) takes one domain per line. Each
domain gets its full report, then a summary table. The exit code is the worst across all domains. End of a real run
of `all --file examples/domains.example.txt` on 2026-12-24:

```text
Batch summary: 3 domain(s)
  DOMAIN       FAIL  ERROR  WARN  PASS  RESULT
  github.com      0      0     1    14  WARN
  google.com      0      0     4    13  WARN
  example.com     0      0     5     6  WARN
  TOTAL           0      0    10    33  WARN
```

## JSON and Markdown

`--json` gives `{ "domain", "checkedAt", "summary", "findings" }`; with `--file`,
`{ "checkedAt", "summary", "domains": [...] }`. Each finding has a `check`, `status`, `title` and a stable rule `id`,
and sometimes `detail`, `remediation` and `key`. One finding:

```json
{ "check": "dmarc", "status": "warn", "title": "No aggregate reporting address (rua)", "id": "dmarc/no-rua",
  "remediation": "Add rua=mailto:<address> to receive aggregate reports." }
```

`--format markdown` prints a summary table and, per domain, only what needs attention.

## SARIF and GitHub code scanning

```bash
node bin/secops.mjs all --file domains.txt --format sarif > secops.sarif
```

- Findings are about domains, so each result points at the line of the domain in your `--file` (or `domains.txt`).
- `fail` and `error` become `error`, `warn` becomes `warning`, `info` with a remediation becomes `note`.
- The fingerprint does not depend on the line, so reordering the file does not reopen alerts.
- The test suite checks the shape against the properties GitHub lists as required. It is not a full JSON Schema
  validation.

Workflow: [examples/github-actions/code-scanning.yml](../examples/github-actions/code-scanning.yml).

## Weekly reports for a customer or project

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="assets/flow-narrow-dark.svg">
  <source media="(max-width: 600px)" srcset="assets/flow-narrow-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="assets/flow-dark.svg">
  <img alt="init creates domains.txt and a weekly workflow. run reads domains.txt, checks each domain against public DNS and the domain's own HTTPS site, and saves an HTML report, a SARIF file and a dated JSON file in the reports folder. The next run in the same folder compares its result with the previous JSON file and lists what was fixed, what is new and what is still open." src="assets/flow-light.svg" width="880">
</picture>

```bash
npx github:UmutBecan/security-operations-toolkit init
npx github:UmutBecan/security-operations-toolkit run
```

- `init` does not write a `.gitignore`. If the folder is a Git repository, keep it private and ignore `reports/`.
- Each later `run` in the same folder lists what was fixed, what is new and what is still open.
- `reports/latest.html` has no script and no external resource, so you can mail it.
- The generated workflow starts from a clean checkout, so in CI it reports the current state only. To compare between
  runs in GitHub Actions, use the [action](action.md).
- The workflow pins actions to commit SHAs and the toolkit to the release tag of the version that ran `init`.
  `init` never overwrites it. In a private repository add `actions: read` for the SARIF upload.

## Other schedules

- [examples/github-actions/domain-check.yml](../examples/github-actions/domain-check.yml): fails the job on exit `2`.
- [examples/scheduled-check.sh](../examples/scheduled-check.sh): cron.

## For contributors

Each check is a lookup (network) and a pure evaluate function (no network). Checks are in `src/checks/`, rule ids in
`src/rules.mjs`, output formats in `src/report.mjs`, `markdown.mjs`, `html.mjs` and `sarif.mjs`, and the action in
`src/action.mjs`. `npm test` needs no network. The TLS check was also run against broken certificates from
badssl.com: [examples/tls-canaries.txt](../examples/tls-canaries.txt).

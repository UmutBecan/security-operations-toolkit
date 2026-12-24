# Changelog

## v1.4.0 — 2026-12-24

### Added
- GitHub Action (`action.yml`): checks domains, compares with the previous run and keeps one issue. Not yet run on GitHub.

### Changed
- SPF lookups are counted through `include:` and `redirect=` (RFC 7208 section 4.6.4), with void lookups. When the total cannot be told, the report says so.
- Bulk-sender readiness no longer marks an SPF record over the lookup limit as OK.
- The text report starts with a verdict and the problems to fix first.
- The `Next:` line appears only when a certificate is expired or close to expiry.
- README is shorter; usage details moved to `docs/usage.md`.
- README and usage page give a command that works without Git: `npx` with the release archive address.
- The example workflows use this release.

### Fixed
- `compare` and `run` listed a problem as fixed when the newer run could not look (DNS timeout, failed connection, skipped check, selector or domain, duplicated, invalid or removed record), when a certificate moved closer to expiry, or when the SPF or DMARC record was deleted. Such findings are now under "Could not re-check", or replaced by the newer one.
- Bulk-sender readiness said READY for a DMARC record with a missing or invalid policy. It is now NOT READY, or CANNOT TELL when a valid `rua` makes RFC 9989 receivers act as if `p=none`.
- An invalid `sp` or `np` makes the whole DMARC policy invalid (RFC 9989 section 4.10.1). `p=reject` was still reported as a pass.
- A subdomain without its own DMARC record got the nearest parent record. It now gets the record of the Organizational Domain, including `psd`, and `np` for subdomains that do not exist (RFC 9989 section 4.10). The walk therefore always asks up to the top-level domain.
- A DMARC record whose version is not exactly `DMARC1` is ignored, as receivers do, and the report says so.
- Security headers are no longer judged on an HTTP error page (`headers/http-error`).
- An HTTP error such as 403 or 503 for `security.txt` was reported as "no file". It is now `disclosure/http-error`.
- The reverse DNS check looks at the same MX hosts and address on every run, whatever the order of the DNS answers.

## v1.3.1 — 2026-12-23

### Fixed
- `init` and the README told you to run `secops`, a command that exists only after a manual install. They now give the full `npx` command.
- The generated weekly workflow uses Node.js 24 (20 reached end of life on 2026-04-30). The toolkit itself still runs on 20 or later.
- README: the closing line promised a Korantix feature that does not exist; the check list, the file overview and the usage block now include `dns`, `disclosure`, `init`, `run` and `compare`; the sample output is from this version.
- The flow diagram shows what `run` reads and saves, in a light, a dark and a phone version.

### Security
- The workflow written by `secops init` and the two example workflows pin every action to a full commit SHA with a version comment. The generated workflow moves from `upload-sarif` v3 to v4 and from `checkout`/`setup-node` v4 to v6/v7, the majors the examples use.
- The generated workflow pins the toolkit to the release tag of the version that wrote it (read from `package.json`); before, it ran the default branch.
- Checkout no longer keeps the token in the Git configuration, and `domain-check.yml` gives its token no permission.
- An existing `.github/workflows/secops-weekly.yml` is never overwritten: delete it and run `secops init` again to get the pinned one.

## v1.3.0 — 2026-12-23

### Fixed (documentation)
- README and flow diagram no longer say that `init` git-ignores `domains.txt` or that the weekly CI run compares with the previous one; it does neither.
- SECURITY.md lists the requests of the `dns` and `disclosure` checks. The example workflow is pinned to the current release.

### Added (new engagement in two commands)
- `secops init` writes `domains.txt` and a weekly GitHub Actions workflow; it never overwrites existing files.
- `secops run` checks every domain in `domains.txt`, saves a dated JSON report, `latest.html` and `latest.sarif` under `reports/`, and compares with the previous run (fixed, new, still open). `--no-fail` keeps the exit code at 0 for scheduled jobs.
- `--format html`: a single-file report with no script and no external resource, status shown by symbol and word as well as colour, text colours chosen for AAA contrast.

### Added

- **`dns` check:** name server redundancy (at least two), CAA presence (RFC 8659) and forward-confirmed reverse DNS of
  the MX hosts (up to five). Public DNS only. A missing CAA is `info`, not a failure.
- **`disclosure` check:** `/.well-known/security.txt` (RFC 9116): present, has a Contact, has a valid and future
  Expires, served as `text/plain`. One read-only HTTPS GET. A missing file is `info`.
- **`secops compare <older.json> <newer.json>`:** remediation tracking between two `--json` reports (single domain or
  `--file` batch): what was fixed, what is new, what is still open. A finding is identified by domain, rule id and key,
  so a reworded title does not look new. Exit `2` only when a new `fail` or `error` appeared.
- Provider detection for default DKIM selectors now also reads the SPF `include:` terms, because a mail security
  gateway in front of the mailbox hides the provider in MX. A hybrid domain checks every provider it uses; Yandex 360 added.
- **Simple form:** `secops example.com` and `secops --file list.txt` run every check; the explicit
  `secops <mail|tls|headers|all> ...` form is unchanged.
- **Bulk-sender readiness:** a plain `READY` / `NOT READY` / `CANNOT TELL` answer at the end of a single-domain text
  report and as `bulkSenderReadiness` in `--json` (additive, only when the mail check ran). It covers SPF, DKIM and
  DMARC only and lists what it does not check (alignment, volume, complaint rate, unsubscribe, reverse DNS).
- **Provider default DKIM selectors:** when no `--dkim-selector` is given and the MX host is Microsoft 365 or Google
  Workspace, the provider's default selectors are checked and reported with the new id `dkim/provider-selectors`.
  A selector that is absent is an `info` finding and `CANNOT TELL` in the readiness answer, never a failure.

## v1.2.0 — 2026-11-17

Pipeline release: many domains in one run, SARIF for GitHub code scanning, a management report, and the
transport-security records mail operators are asked about (MTA-STS, TLS-RPT, DKIM for known selectors).
Exit codes are unchanged (`0` / `1` / `2`). `--json` for a single domain keeps its shape; findings gained an `id`.

### Added

- **Batch mode:** `secops all --file domains.txt` (also `mail`, `tls`, `headers`; `-` reads stdin). One domain per
  line, `#` comments and blank lines ignored, duplicates removed, every line validated with the single-domain
  validator. Invalid lines abort with exit `1` and `file:line` messages (`--skip-invalid` warns and continues).
  Bounded concurrency (`--concurrency`, default 4, max 16). Per-domain output plus a summary table; the exit code is
  the worst across all domains. `--json` returns `{ checkedAt, summary, domains: [...] }`.
- **`--format text|json|sarif|markdown`.** `--json` stays as an alias of `--format json`.
- **SARIF 2.1.0** (`--format sarif`) for GitHub code scanning: `fail`/`error` → `error`, `warn` → `warning`,
  actionable `info` → `note`, `pass` and plain `info` omitted. Each result is anchored to the line of the domain in the
  `--file` (or `domains.txt`), with the domain in the message, `logicalLocations` and a stable
  `partialFingerprints.primaryLocationLineHash`. `validateSarifShape` checks the properties GitHub documents as required.
  `examples/github-actions/code-scanning.yml` runs it and uploads with `github/codeql-action/upload-sarif@v4`.
- **Stable rule ids** on every finding (`dmarc/legacy-pct`, `mx/implicit`, `tls/expired`, ...), with a catalog in
  `src/rules.mjs` and a test that keeps it in sync with the checks. Listed in `docs/checks.md`.
- **`--format markdown`:** summary table per domain, then findings with remediation. Target-controlled text is escaped.
- **MTA-STS (RFC 8461):** `_mta-sts.<domain>` TXT (§3.1), then the policy from `https://mta-sts.<domain>/.well-known/mta-sts.txt`
  (§3.2): `version`, `mode`, `mx`, `max_age`. Findings: missing (info), invalid record, policy unavailable, wrong media type,
  invalid policy, `testing` (warn), MX hosts not covered by the `mx` patterns (§4.1, warn), `max_age` under one week (§3.2/§10, warn).
- **TLS-RPT (RFC 8460 §3):** `_smtp._tls.<domain>`; missing is info, a valid `rua` passes, an invalid record warns.
- **DKIM (`--dkim-selector s1,s2`):** checks `<selector>._domainkey.<domain>`: missing key at that selector, revoked
  (empty `p=`, RFC 6376 §3.6.1), RSA key size (RFC 8301 §3.2: under 1024 fail, under 2048 warn), Ed25519 (RFC 8463),
  `t=y`. Without a selector the report says DKIM was **not evaluated**; it is never reported as missing.
- **Output hygiene:** control characters in text taken from DNS/HTTP are replaced before printing.
- Tests: 71 → 177. Offline throughout (injected lookups/fetch, a loopback HTTP server for the fetcher).

### Security

- The MTA-STS policy fetch is SSRF-guarded: host derived from the validated domain only, internal names and IP
  literals refused, connect-time address must be public (no DNS-rebinding gap), no redirects followed (RFC 8461 §3.3),
  HTTPS on 443 only, 10 s timeout, 64 KB cap. Details in `SECURITY.md`.

### Changed

- The text report has new `[MTA-STS]`, `[TLS-RPT]` and `[DKIM]` sections under `mail`/`all`. Scripts that parse the
  text report should use `--format json` (findings now carry `id`) instead.
- Unknown command-line options are now a usage error (exit `1`) instead of being read as the domain argument.

## v1.1.0 — 2026-11-17

Follows the existing `v1.0.0` tag (`9f2859e`, published without release notes).

### Changed (findings)

- **DMARC `pct` is now reported as a legacy tag.** RFC 9989 (DMARCbis, May 2026) removed `pct`
  (Appendix A.6; registered as *historic*). Under section 4.7 unknown tags MUST be ignored, so receivers that follow
  RFC 9989 apply the policy to all failing mail. `pct` below 100 is a `warn` (not an enforcement percentage) and
  `pct=100` is `info`; both carry a remediation. Receivers still on RFC 7489 may sample by `pct`, which the finding says.
- **DMARC `t` tag.** The RFC 9989 replacement for `pct=0`/`pct=100` is understood: `t=y` is a `warn` when the policy
  is `quarantine`/`reject` (failing mail is handled one level lower), `info` with `p=none`; an invalid value warns.
- **DMARC discovery follows the RFC 9989 section 4.10 DNS tree walk.** If `_dmarc.<domain>` has no record, parent names
  are queried (bounded: at most 8 lookups, names above 8 labels shortened to 7). An inherited record is labelled as
  such and judged by `sp` (falling back to `p`). "No DMARC record found" now lists every name that was queried.
- **No MX no longer means "does not receive mail".** Per RFC 5321 section 5.1 a domain without MX records uses its
  own A/AAAA as an implicit MX, so that case is now a `warn` with the addresses and a hint to publish explicit MX
  or a Null MX. Only a Null MX (RFC 7505, `0 .`) is reported as "accepts no mail". No MX and no A/AAAA is `info`.

### Added

- `--help` / `-h` print usage on stdout and exit `0`. Invalid input still prints usage on stderr and exits `1`.
- One-line next-step hint at the end of the text report; `--no-hint` suppresses it. It is never part of `--json`.
  Exit codes are unchanged.
- `examples/github-actions/domain-check.yml`: scheduled workflow pinned to a release tag; fails on exit code 2.
- CI runs the tests on Node 20, 22 and 24.
- `src/cli.mjs`: CLI logic moved out of `bin/secops.mjs` so it can be tested offline (checks and output are injectable).

### Tests

- 46 → 71 tests. One existing assertion in `test/mail.test.mjs` was updated for the new `pct` wording.
  New tests live in `test/mail.rfc.test.mjs` and `test/cli.extra.test.mjs`.

### References

- RFC 9989, DMARC: sections 4.7, 4.10, 4.10.1, Appendix A.6, C.5.2 — https://www.rfc-editor.org/rfc/rfc9989.html
- RFC 5321, SMTP: section 5.1 (implicit MX) — https://www.rfc-editor.org/rfc/rfc5321.html#section-5.1
- RFC 7505, Null MX: section 3 — https://www.rfc-editor.org/rfc/rfc7505.html

## v0.1.0

Initial release: `mail` (MX, SPF, DMARC), `tls`, `headers`, `all`, `--json`, exit codes 0/1/2.

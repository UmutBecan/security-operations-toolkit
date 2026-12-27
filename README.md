# security-operations-toolkit

[![test](https://github.com/UmutBecan/security-operations-toolkit/actions/workflows/test.yml/badge.svg)](https://github.com/UmutBecan/security-operations-toolkit/actions/workflows/test.yml)

It checks a domain from the outside: email authentication (SPF, DMARC, MTA-STS, TLS-RPT, DKIM), the TLS certificate, HTTP security headers, name servers, CAA and `security.txt`.
It only reads public data, needs no password, and gives a reason for every problem it reports.

**Mail landing in spam?** Run `npx github:UmutBecan/security-operations-toolkit mail yourdomain.com` (needs Node.js 20 or later and Git). It checks the SPF and DMARC records, checks DKIM where the selector is known, and gives a fix for the problems it reports. It does not check message content, sending reputation or complaint rate, so clean records do not guarantee the inbox. No terminal? [korantix.io](https://korantix.io), my own service, scans a domain in the browser, free and without sign-up.

## Run it

Node.js 20 or later. No install, no dependencies.

```bash
npx github:UmutBecan/security-operations-toolkit yourdomain.com
```

That address needs Git on your computer. Without Git, npm stops with `spawn git ENOENT`; use the release archive:

```bash
npx https://github.com/UmutBecan/security-operations-toolkit/archive/refs/tags/v1.4.0.tar.gz yourdomain.com
```

Only check domains you own or are allowed to assess.

The package is not on npm. The npm name `secops` belongs to someone else, so always use one of the addresses above.

## What you get

The verdict and the problems to fix first are at the top. This is real output of `node bin/secops.mjs tls expired.badssl.com --no-hint` from a clone, run on 2026-12-24:

```text
Target: expired.badssl.com
Verdict: ACTION REQUIRED. 2 failed.
Fix first:
  FAIL  [tls] Certificate not trusted (CERT_HAS_EXPIRED)
  FAIL  [tls] Certificate expired 4274 day(s) ago

[TLS]
  FAIL  Certificate not trusted (CERT_HAS_EXPIRED)
        → Serve a certificate from a public CA that covers this hostname, with the full intermediate chain.
  FAIL  Certificate expired 4274 day(s) ago
        valid to Apr 12 23:59:59 2015 GMT; issuer COMODO CA Limited
  PASS  Negotiated TLSv1.2

Summary: 1 pass · 0 warn · 2 fail · 0 info · 0 error
```

A full run also says whether the domain has the SPF, DKIM and DMARC records that Gmail, Yahoo and Outlook ask of bulk senders: [example.com output](examples/example.com.txt).

Exit code: `0` no failures, `1` wrong arguments, `2` at least one failure or a check that could not run.

## Watch domains with GitHub Actions

Copy [weekly-watch.yml](examples/github-actions/weekly-watch.yml) to `.github/workflows/` in a private repository and add a `domains.txt` file at the repository root, one domain per line.

It is scheduled for Mondays. Start it once by hand (Run workflow) and read the job summary before you rely on the schedule. The action compares each run with the last one and keeps one issue: it changes only when a failure appears or is fixed. The action has unit tests but has not been run on GitHub yet. Details: [docs/action.md](docs/action.md).

## Other tools

Use [checkdmarc](https://github.com/domainaware/checkdmarc) (Python) when email DNS is the job and you need more depth: DNSSEC, BIMI, DANE, optional STARTTLS tests of the mail servers, or checks of DMARC report authorization.

Use [testssl.sh](https://github.com/testssl/testssl.sh) (Bash) when TLS is the job: protocols, ciphers, key exchanges and known cryptographic flaws, on any port, including STARTTLS services.

Use this toolkit when you want one command over mail, certificate, headers and DNS basics for a list of domains, with JSON, Markdown, HTML or SARIF output.

## Limits

- It does not check DNSSEC, DANE/TLSA or BIMI.
- TLS: port 443 only, the negotiated protocol only. No cipher list.
- DKIM selectors cannot be listed from DNS. Without `--dkim-selector` it tries the default names of a few mail providers, or says it did not check. It does not report DKIM as missing from a guess.
- SPF: the lookup total follows `include:` and `redirect=`. Macros, loops and unreadable records give "cannot tell".
- CSP is checked for presence, not strength.
- One vantage point at one moment. DNS caches and CDNs can answer differently elsewhere.

## More

- [Usage](docs/usage.md): options, lists of domains, weekly reports, SARIF for code scanning
- [What each check does](docs/checks.md)
- [Security](SECURITY.md): every connection the tool makes
- [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

For daily monitoring with email alerts on changes and PDF reports, see [korantix.io](https://korantix.io) (paid plans).

[MIT](LICENSE) · [Umut Becan](https://github.com/UmutBecan) · [LinkedIn](https://www.linkedin.com/in/umutbecan)

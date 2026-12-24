# Checks

Every finding has a **stable rule id** (`<check>/<slug>`), a status (`pass`, `info`, `warn`, `fail`, `error`) and,
where useful, a remediation. Ids are what SARIF, code scanning and any ticketing built on `--format json` key on;
they never change meaning (see `src/rules.mjs`). Status mapping to SARIF levels: `fail`/`error` → `error`,
`warn` → `warning`, `info` with a remediation → `note`, `pass` and plain `info` are not reported.

## mail

### MX, SPF, DMARC

| Rule id | Rule | Status |
|---|---|---|
| `mx/list` | MX list | info |
| `mx/null` | Null MX (RFC 7505, `0 .`): explicitly accepts no mail | info |
| `mx/implicit` | No MX but A/AAAA present: implicit MX (RFC 5321 §5.1) | warn |
| `mx/none` | No MX and no A/AAAA | info |
| `spf/missing` | No SPF record | fail |
| `spf/multiple` | More than one SPF record (RFC 7208 permerror) | fail |
| `spf/plus-all` | `+all` or bare `all` | fail |
| `spf/neutral-all` | `?all` | warn |
| `spf/no-all` | No `all` and no `redirect=` | warn |
| `spf/softfail`, `spf/hardfail` | `~all` / `-all` | pass |
| `spf/lookup-limit` | More than 10 DNS-querying terms, counting through `include:` and `redirect=` | fail |
| `spf/lookup-count` | The total is 10 or fewer | info |
| `spf/lookup-unknown` | Cannot tell the total: an `include:` or `redirect=` target loops, has no SPF record, has several, or does not answer | warn |
| `spf/lookup-macro` | Cannot tell the total: a macro in `include:` or `redirect=` | info |
| `spf/void-lookups` | More than 2 lookups return no records | warn |
| `spf/void-unknown` | A lookup failed, so the number of void lookups is not known | info |
| `spf/ptr` | `ptr` mechanism (deprecated) | warn |
| `dmarc/missing` | No DMARC record at `_dmarc.<domain>` or, via the RFC 9989 §4.10 tree walk, at a parent | fail |
| `dmarc/record` | Record found (inherited records are labelled and judged by `sp`, or `np` when the subdomain does not exist, else `p`) | info |
| `dmarc/multiple` | More than one DMARC record | fail |
| `dmarc/policy-reject`, `dmarc/policy-quarantine` | `p=reject` / `p=quarantine` | pass |
| `dmarc/policy-none` | `p=none` | warn |
| `dmarc/policy-invalid` | Missing or invalid `p=`, or an invalid `sp=` or `np=` | fail |
| `dmarc/policy-fallback-none` | Invalid policy with a valid `rua`: RFC 9989 receivers act as if `p=none` (§4.10.1) | info |
| `dmarc/legacy-pct` | Legacy `pct` below 100 (removed in RFC 9989, ignored by its receivers) / `pct=100` | warn / info |
| `dmarc/test-mode` | `t=y` with `quarantine`/`reject` (RFC 9989 test mode) | warn |
| `dmarc/test-mode-noop`, `dmarc/invalid-t` | `t=y` with `p=none` / an invalid `t` value | info / warn |
| `dmarc/no-rua` | No `rua` | warn |
| `<check>/lookup-error` | The DNS query failed | error |

**DMARC discovery:** `_dmarc.<domain>` first, then the parent names of the RFC 9989 section 4.10 DNS tree walk
(at most 8 lookups; names with more than 8 labels are shortened to 7). The walk stops at `psd=n` or
`psd=y`. The record of the Organizational Domain applies: the one with `psd=n`, else the one directly below a `psd=y`
name, else the one with the fewest labels. Without one, the `psd=y` record itself applies. A parent name with several
DMARC records contributes none; several at the domain itself are reported as `dmarc/multiple` and the walk is not made. A domain does not exist when DNS answers NXDOMAIN; only then is `np` used.

**SPF lookup count (RFC 7208 section 4.6.4):** the terms `include`, `a`, `mx`, `ptr`, `exists` and `redirect=` are
counted, and `include:` and `redirect=` targets are read and counted too. The number is the worst case: a sender that
matches nothing. Terms after `all` are skipped, and so is `redirect=` when the record has `all`.

- The walk stops after 30 terms, so one record cannot cause unbounded DNS queries. The title then says "At least".
- More than 10 is a `fail`, even if part of the chain could not be read.
- 10 or fewer with a part that could not be read is "cannot tell", never a count that looks complete.
- A void lookup is a name that does not exist or has no records. For `a` it means neither A nor AAAA.
  A macro or a DNS error on `a`, `mx` or `exists` leaves that term out of the void count.
- Not counted: the address lookups behind `mx` and `ptr` (RFC 7208 also limits each of those to 10).

### MTA-STS (RFC 8461)

Looks up the TXT record `_mta-sts.<domain>` (§3.1). Only if a valid record exists, fetches the policy from
`https://mta-sts.<domain>/.well-known/mta-sts.txt` (§3.2) and compares it with the domain's real MX hosts.

| Rule id | Rule | Status | RFC 8461 |
|---|---|---|---|
| `mta-sts/missing` | No `v=STSv1` TXT record. MTA-STS is optional hardening, so this is not a failure | info | §3.1 |
| `mta-sts/invalid-record` | More than one `v=STSv1` record, or `id` missing / not 1-32 alphanumerics (senders then assume no policy) | warn | §3.1 |
| `mta-sts/record` | Valid TXT record | info | §3.1 |
| `mta-sts/policy-unavailable` | TXT published but the policy cannot be fetched: non-200, any 3xx (never followed), TLS/DNS error, timeout, over 64 KB, or the host resolves to a non-public address | warn | §3.3 |
| `mta-sts/content-type` | Policy not served as `text/plain` | warn | §3.2 |
| `mta-sts/policy-invalid` | `version` not `STSv1`, `mode` not enforce/testing/none, `max_age` not a number or above 31557600, invalid or no `mx` | warn | §3.2 |
| `mta-sts/policy` | Parsed policy (mode, max_age, mx patterns) | info | §3.2 |
| `mta-sts/mode-enforce` | `mode: enforce` | pass | §5 |
| `mta-sts/mode-testing` | `mode: testing`: delivery is not blocked on TLS failures | warn | §5 |
| `mta-sts/mode-none` | `mode: none`: policy inactive (the documented way to withdraw MTA-STS) | info | §5, §8.3 |
| `mta-sts/mx-mismatch` | At least one actual MX host matches none of the policy's `mx` patterns | warn | §4.1 |
| `mta-sts/mx-covered` | Every MX host is covered | pass | §4.1 |
| `mta-sts/max-age-low` | `max_age` below 604800 s (one week) | warn | §3.2, §10 |
| `mta-sts/max-age-ok` | `max_age` at least one week | pass | §3.2 |

Notes on the RFC basis:

- **Pattern matching (§4.1):** a pattern is an exact name or `*.<suffix>`; the wildcard matches exactly one
  left-most label, so `*.example.com` matches `mail.example.com` but not `example.com` or `foo.bar.example.com`.
- **`max_age` threshold:** §3.2 says the value is "expected ... typically ... in the range of weeks or greater"
  and defines 31557600 (one year) as the maximum; §10 says to prefer values "as long as is practical". The RFC gives no
  numeric minimum, so one week (604800) is this tool's reading of "weeks"; it is a `warn`, never a `fail`.
  Not applied for `mode: none`, where §8.3 recommends a small `max_age` (e.g. one day) on purpose.
- **Redirects (§3.3):** "HTTP 3xx redirects MUST NOT be followed". The toolkit follows none, which also rules out
  redirects to another host.
- **Limits (§3.3):** suggested timeout one minute and maximum policy size 64 KB. The toolkit uses 10 s and 64 KB.
- **Not checked:** the MX hosts' own certificates and STARTTLS (§4.2), and whether the HTTPS certificate covers
  `mta-sts.<domain>` beyond what Node's default verification enforces (a failure is reported as `policy-unavailable`).
- The `version`/`v=` tokens are case-sensitive, as in the ABNF.

### TLS-RPT (RFC 8460)

Looks up the TXT record `_smtp._tls.<domain>` (§3).

| Rule id | Rule | Status | RFC 8460 |
|---|---|---|---|
| `tls-rpt/missing` | No `v=TLSRPTv1` record. Optional, so not a failure | info | §3 |
| `tls-rpt/invalid-record` | More than one `v=TLSRPTv1` record (senders assume it is not implemented), or `rua` missing / not `mailto:` or `https:` URIs | warn | §3 |
| `tls-rpt/present` | Valid record with `rua` | pass | §3 |

### DKIM (`--dkim-selector`)

A DKIM key lives at `<selector>._domainkey.<domain>` (RFC 6376 §3.6.2) and **selectors cannot be enumerated from
DNS**. Without `--dkim-selector` the toolkit therefore reports `dkim/not-evaluated` (info) and **never** reports DKIM
as missing. With `--dkim-selector s1,s2` (at most 10, each a valid DNS label sequence) each named selector is checked:

| Rule id | Rule | Status | Reference |
|---|---|---|---|
| `dkim/not-evaluated` | No selector given and the MX host is not a known provider | info | |
| `dkim/provider-selectors` | MX host is Microsoft 365 or Google Workspace; its default selectors were checked | info | A selector that is not found is then reported as info, not warn |
| `dkim/selector-not-found` | No DKIM record at that selector. States that other selectors may still exist | warn | RFC 6376 §3.6.2 |
| `dkim/multiple-records` | Several key records at one selector; the first is evaluated | info | |
| `dkim/invalid-key` | `p=` absent, not valid base64, or not a parseable RSA key / 32-byte Ed25519 key | fail | RFC 6376 §3.6.1 |
| `dkim/revoked` | Empty `p=`: the key is revoked and signatures with this selector fail | warn | RFC 6376 §3.6.1 |
| `dkim/key-too-short` | RSA key under 1024 bits | fail | RFC 8301 §3.2 |
| `dkim/key-below-2048` | RSA key of 1024 to 2047 bits | warn | RFC 8301 §3.2 |
| `dkim/key-ok` | RSA key of 2048 bits or more, or a valid `k=ed25519` key | pass | RFC 8301 §3.2, RFC 8463 |
| `dkim/key-type-unknown` | `k=` other than `rsa`/`ed25519`; verifiers ignore it | info | RFC 6376 §3.6.1 |
| `dkim/testing` | `t=y`: verifiers do not treat failures differently from unsigned mail | info | RFC 6376 §3.6.1 |

## tls

| Rule id | Rule | Status |
|---|---|---|
| `tls/trusted` | Chain and hostname trusted by Node's CA store | pass |
| `tls/untrusted` | Not trusted (reason reported, e.g. expired, wrong host, self-signed) | fail |
| `tls/expired` | Expired | fail |
| `tls/expiring-soon` | Expires in < 14 days | fail |
| `tls/expiring` | Expires in < 30 days | warn |
| `tls/valid` | Valid for 30 days or more | pass |
| `tls/protocol-ok` | Negotiated TLS 1.2 / 1.3 | pass |
| `tls/legacy-protocol` | Negotiated anything older | fail |
| `tls/expiry-unknown`, `tls/connect-error` | Expiry unreadable / connection failed | error |

**Limitation:** only port 443, only the negotiated protocol version.

## headers

Fetches `https://<domain>/` (following redirects) and evaluates the final response.

| Rule id | Rule | Status |
|---|---|---|
| `headers/not-https` | Final URL not HTTPS | fail |
| `headers/hsts-missing`, `headers/hsts-short` | `Strict-Transport-Security` missing or `max-age` < 180 days | warn |
| `headers/csp-missing` | `Content-Security-Policy` missing | warn |
| `headers/nosniff-missing` | `X-Content-Type-Options: nosniff` missing | warn |
| `headers/framing-missing` | No CSP `frame-ancestors` and no `X-Frame-Options: DENY/SAMEORIGIN` | warn |
| `headers/referrer-missing` | `Referrer-Policy` not set | info |
| `headers/version-disclosed` | Version number in `Server` / `X-Powered-By` | info |
| `headers/request-error` | HTTPS request failed | error |
| `headers/http-error` | The final response is an HTTP error (400 or above): headers are not evaluated | info |
| `headers/response`, `headers/hsts-ok`, `headers/csp-ok`, `headers/nosniff-ok`, `headers/framing-ok`, `headers/referrer-ok` | Informational / passing results | info / pass |

**Limitation:** CSP is checked for presence only; its policy strength is not graded.

## dns

Public DNS only; nothing is sent to the domain's servers except ordinary resolver queries.

| id | Meaning | Status |
|---|---|---|
| `dns/ns-ok` | Two or more distinct name servers | pass |
| `dns/ns-single` | Fewer than two name servers (RFC 2182 section 5) | warn |
| `dns/caa-present` | A CAA record restricts which certificate authorities may issue (RFC 8659) | pass |
| `dns/caa-missing` | No CAA record, so any authority may issue | info |
| `dns/mx-ptr-ok` | An MX host's address has a PTR name that resolves back to it | pass |
| `dns/mx-ptr-missing` | An MX host's address has no reverse DNS | warn |
| `dns/mx-ptr-mismatch` | The PTR name does not resolve back to the address | warn |
| `dns/*-lookup-error` | The DNS query failed | error |

At most five MX hosts are checked. This covers the servers that receive mail for the domain, not the addresses that send it.

## disclosure

One read-only `GET https://<domain>/.well-known/security.txt` (RFC 9116).

| id | Meaning | Status |
|---|---|---|
| `disclosure/ok` | Contact present and Expires in the future | pass |
| `disclosure/missing` | No file, or the server returned an HTML page instead | info |
| `disclosure/http-error` | HTTP error other than 404 or 410: the file could not be read | info |
| `disclosure/no-contact` | No `Contact:` field | warn |
| `disclosure/no-expires` | No valid `Expires:` field | warn |
| `disclosure/expired` | `Expires:` is in the past | warn |
| `disclosure/content-type` | Not served as `text/plain` | info |
| `disclosure/request-error` | The HTTPS request failed | error |

## compare

`secops compare <older.json> <newer.json>` reads two `--json` reports and lists the findings (status warn, fail or error)
that were fixed, are new, or are still open. A finding is identified by domain, rule id and key. Exit `0`, or `2` when a
new `fail` or `error` appeared; invalid input exits `1`.

An old finding is listed under "Could not re-check", not "Fixed", when the newer run did not evaluate it: the lookup or
connection failed, that check or DKIM selector was not part of the run, or the record is now duplicated, invalid or gone.
When a certificate moves closer to expiry or an SPF or DMARC record is deleted, the new finding replaces the old. Only two reports are compared, so a later run no longer knows
about it. The findings of a domain that left the list are shown the same way.

GitHub code scanning does its own comparison of SARIF files by rule id. A failed lookup has its own rule id, so an
earlier alert may be closed there until the next successful run.

# Contributing

Thanks for looking. This is a small, read-only domain security CLI; changes that keep it small and deterministic are the most welcome.

## Good contributions

- A **check** that is wrong, noisy or missing: open an issue with the domain type (not a customer name), the output you got and the output you expected.
- A **fixture** that reproduces a real DNS, TLS or header edge case (synthetic values only).
- **Tests** for parsing edge cases, especially where a malformed record could be reported as healthy.
- Corrections to the documentation where it claims more than the code does.

## Ground rules

- Node 20 or newer, standard library only. No new dependencies.
- Run `npm test` before opening a pull request. Do not lower the test count.
- Do not overwrite existing tests; extend them or add a clearly named companion file.
- The tool stays read-only: it queries public DNS, TLS and HTTP data and never needs credentials.
- A check reports what it can verify. DKIM is never reported missing without a known selector.
- Describe what something does, not how good it is. No unverifiable claims.
- Do not paste code or text from other projects unless the license allows it and you cite it.

## Process

Open an issue first for anything larger than a typo. Small pull requests, one change each. Be kind in review; this is a one-person project and replies may take a few days.

By contributing you agree that your contribution is licensed under the MIT license of this repository.

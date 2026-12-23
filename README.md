<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg" />
  <img alt="Security Testing: Defensive checks against OWASP Juice Shop, running locally in Docker" src=".github/assets/banner-light.svg" width="100%" />
</picture>
</h1>

[![CI](https://github.com/VincentJerico/security-testing/actions/workflows/ci.yml/badge.svg)](https://github.com/VincentJerico/security-testing/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

<sub>QA portfolio: [01 journey](https://github.com/VincentJerico/qa-engineering-journey) · [02 framework](https://github.com/VincentJerico/playwright-framework-template) · [03 api](https://github.com/VincentJerico/api-testing-framework) · [04 taskflow](https://github.com/VincentJerico/taskflow-under-test) · [05 accessibility](https://github.com/VincentJerico/accessibility-testing) · **06 security** · [07 performance](https://github.com/VincentJerico/performance-testing) · [playwright-ci](https://github.com/VincentJerico/playwright-ci) · [live site](https://vincentjerico.vercel.app) · [profile](https://github.com/VincentJerico)</sub>

Defensive security checks a QA team can run in CI: response headers, cookies, error pages, a passive
ZAP scan and a dependency scan. The target is
[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a deliberately vulnerable training
app from OWASP, running locally in Docker.

## What it found

| ID  | Finding                                                                                      | Severity |
| --- | -------------------------------------------------------------------------------------------- | -------- |
| S-1 | No `Content-Security-Policy` header                                                          | Medium   |
| S-2 | No `Referrer-Policy` header                                                                  | Low      |
| S-3 | Deprecated `Feature-Policy` only, no `Permissions-Policy`                                    | Low      |
| S-4 | `Access-Control-Allow-Origin: *`, so any site can read the API                               | Medium   |
| S-5 | The 500 page for an unknown API route shows a stack trace                                    | Low      |
| S-6 | The login `token` cookie is set without `HttpOnly`                                           | Medium   |
| S-7 | Order history without a login returns a 500 with a stack trace                               | Low      |
| D-1 | 130 unique high or critical CVEs in the app's dependencies, most of them in Node.js packages | High     |

Juice Shop is vulnerable on purpose, so finding problems is expected. What this repo shows is the
method: I observed each S finding by hand, then pinned it with a test that turns red if the finding
is fixed or a new one appears. The full write-up, mapped to the OWASP Top 10, is in
[docs/FINDINGS.md](docs/FINDINGS.md).

## Scope

Every check runs against `localhost` only. `src/target.ts` refuses any other host before a test
starts, and a test proves it does.

## Getting started

Needs Node 22 and Docker.

```bash
npm install
npm run app:start   # starts Juice Shop on http://localhost:3000
npm test
npm run scan:baseline   # ZAP passive scan, report in zap/report.html
npm run app:stop
```

## ZAP baseline scan

ZAP 2.17.0 runs a passive scan of the local app over Docker's private network and writes
`zap/report.html`. [`zap/rules.conf`](zap/rules.conf) decides what fails the build. Every rule
that passes today is set to FAIL, so a new issue breaks CI. The 8 issues Juice Shop already has
(for example, no Content-Security-Policy header) are set to WARN and listed in the
[findings report](docs/FINDINGS.md#zap-baseline-warnings). Three rules are ignored: one is about the
scanner itself, and two are informational.

## Header, cookie and error-page checks

[`src/headers.ts`](src/headers.ts) checks response headers against a short policy and spots
stack traces in error pages. A self-test proves it can fail: a compliant header set passes, and
each planted defect is reported. Against Juice Shop, findings S-1 to S-7 are pinned as they are today.

A pinned check turns red when a finding is fixed and when a new one appears. MIME sniffing and
clickjacking protection already work, and a test keeps them that way. S-6 is checked in a real
browser after logging in through the login page with a throwaway local account, and account-only
endpoints are checked to refuse requests that carry no token.

## Dependency scanning

- This repo's own dependencies are gated in CI with `npm audit --audit-level=high`.
- `npm run scan:deps` scans the Juice Shop image with Trivy 0.76.0 and prints the unique CVEs by
  severity. Juice Shop is deliberately vulnerable, and Trivy's database changes daily, so this
  scan reports and doesn't gate. `vm2` has the most, with 45 of the 130.
- The same script first scans [a fixture lockfile](fixtures/vulnerable-lockfile/) that pins a
  lodash version with a known CVE, and fails unless Trivy reports it. That proves the scan
  actually detects known issues.

## Reusable security gate

The header and error-page checks also work as a composite action for other repos. The calling job
starts its own app on localhost, then runs the gate against it:

```yaml
- run: npm start & # however the app starts; it must listen on localhost
- uses: VincentJerico/security-testing/gate@<commit sha>
  with:
    policy: .github/security-gate.json
    target-url: http://localhost:3000
    zap-rules: zap/rules.conf # optional: also run ZAP's passive baseline
```

The policy lists the routes to check, an unknown route to probe for stack traces, and the
findings the repo has accepted for now, each with a reason
([example](gate/examples/juice-shop.policy.json)). Like the pinned tests here, the gate fails on a
finding nobody accepted and on an accepted finding that no longer happens, so the policy can't go
stale. It refuses any target that isn't localhost, and it runs its checks in a `node:22`
container, so it doesn't change the calling job's Node version.

CI runs the gate against Juice Shop twice: with [its policy](gate/examples/juice-shop.policy.json)
(S-1 to S-5 accepted, plus the ZAP rules) it must pass, and with a policy that accepts nothing it
must fail. [`gate.selftest.spec.ts`](tests/gate.selftest.spec.ts) pins the policy logic.

## Nightly drift watch

Both images are pinned, so Juice Shop and ZAP don't change between runs. What does change is
what's known about them: Trivy's database adds new CVEs for packages Juice Shop already ships.
[`nightly.yml`](.github/workflows/nightly.yml) re-runs every check each night and compares the
scans with [`baseline/findings.json`](baseline/findings.json): the 130 CVE IDs and 9 ZAP alerts
from the scan on 2026-11-06.

- A new CVE or ZAP alert, or a pinned test that fails, fails the run and opens one issue labelled
  [`security-drift`](https://github.com/VincentJerico/security-testing/issues?q=label%3Asecurity-drift),
  or comments on it if one is already open. The issue links each new CVE.
- The next clean run comments on that issue and closes it.
- A finding that disappears is listed but doesn't fail the run. Update the baseline in a PR with
  `npm run scan:deps && npm run scan:baseline && npm run baseline:update`.

Self-tests pin both halves: [`drift.selftest.spec.ts`](tests/drift.selftest.spec.ts) plants a
new CVE and a new ZAP alert and expects the check to exit 1, and
[`drift-issue.selftest.spec.ts`](tests/drift-issue.selftest.spec.ts) runs the issue script with a
fake `gh` for each case.

## GitHub Security tab

On every push to `main`, CI uploads both scans to GitHub code scanning, so the findings show up
in the repo's **Security > Code scanning** view with their history, not only in zip artifacts.

- Trivy's image report is converted to SARIF with `trivy convert`, under the category
  `trivy-juice-shop`.
- ZAP has no SARIF output, so [`scripts/zap-to-sarif.ts`](scripts/zap-to-sarif.ts) converts
  `zap/report.json`, under the category `zap-juice-shop`. ZAP findings are about URLs, not files,
  so each alert points at the line of [`zap/rules.conf`](zap/rules.conf) that decides whether it
  fails the build. Informational alerts are left out. A self-test pins the conversion.

These are findings in Juice Shop, the target, not in this repo's code. Pull requests convert the
reports but don't upload them.

## Structure

```
security-testing/
├── src/          # target guard, header policy, cookie checks, Juice Shop client
├── tests/        # pinned findings, plus a self-test for every checker
├── zap/          # rules.conf: which ZAP rules fail, warn or are ignored
├── scripts/      # ZAP and Trivy runs, SARIF conversion, drift check and its issue
├── baseline/     # known CVEs and ZAP alerts for the nightly comparison
├── gate/         # the reusable composite action and an example policy
├── fixtures/     # a lockfile with a known CVE that the scanner must catch
└── docs/         # FINDINGS.md
```

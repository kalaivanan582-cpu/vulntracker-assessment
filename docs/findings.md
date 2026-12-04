# Security Findings

**Scope:** the VulnTracker API (`app/`), the Shared Report Link feature I added, the notification
service (`notify/`), the Docker image and the Helm chart.
**Method:** seven scans plus a manual code review. Raw tool output is in `reports/` (before fixes) and
`reports/after/` (after fixes).

## 1. What VulnTracker holds, and why that sets the severity

VulnTracker stores a company's **unfixed vulnerabilities**: which systems are weak, how, and since when.
That is the best possible shopping list for an attacker, so the damage from a leak is high even though the
application is small. Two facts shape the ratings below:

- **Anyone can register an account** (`/auth/register` is open). "Requires login" is therefore a weak barrier,
  and I treat any bug reachable by a logged-in user as reachable by the internet.
- **Shared links go to outsiders** (customers, auditors). Whatever a link exposes leaves the company's control.

Severity is my own assessment (impact × how easily it can be reached in *this* app), not the tool's label.
Where I disagree with a tool, the table says so.

## 2. Tools chosen, and why

| Scan | Tool | Why this one |
|---|---|---|
| SAST | **Semgrep** (Python + JS + secrets + OWASP rule packs) | One free tool for both services; rules are readable and match on code patterns |
| SAST | **Bandit** | Python-specific second opinion. It caught two hardcoded secrets that Gitleaks missed |
| SCA | **pip-audit** | Audits the pinned `requirements.txt`, including transitive packages, against PyPI advisory data |
| SCA | **npm audit** | Native audit of the Node lockfile |
| Container | **Trivy** | One tool covering OS packages, language packages, Dockerfile misconfigurations and secrets in the image |
| IaC | **Checkov** | Renders the Helm chart and checks it against Kubernetes policies |
| Secrets (bonus) | **Gitleaks** | Scans git *history*, which the others do not |

No single tool found everything. Gitleaks found 2 of the 4 hardcoded secrets, Bandit found the other 2
(it catches by variable name, Gitleaks by entropy). **Semgrep found 4 issues, but manual review found
about ten more**, including every access-control flaw, the CORS misconfiguration, and a leak in my own
feature that no scanner can see. Scanners are a floor, not a verdict.

## 3. Results at a glance

| Scan | Before | After |
|---|---|---|
| Semgrep | 4 (2 error, 2 warning) | 0 |
| Bandit | 4 | 1 (false positive, see F-18) |
| pip-audit | 65 advisories in 7 packages | 0 |
| npm audit | 11 (1 critical, 5 high, 2 moderate, 3 low) | 0 |
| Trivy, critical / high | 5 / 110 | 2 / 92 (all Debian packages without a vendor fix) |
| Trivy, total | 436 | 380 |
| Checkov | 90 passed, 6 failed | 91 passed, 5 failed (the pull-policy finding was fixed after the main after-scan, see F-17) |
| Gitleaks | 2 | 5 (2 are the old secrets in history, 3 are false positives, now allowlisted) |
| Python tests | 10 | 50 |
| Node tests | 8 | 9 |

## 4. Findings

Status: **Fixed** = changed in code with a regression test. **Deferred** = see `docs/remediation-plan.md`.
Location: **Starter** = in the code I was given. **New** = in the Shared Report Link feature I wrote.

| ID | Finding | Detected by | Severity and why | Business impact in this app | Location | Status |
|---|---|---|---|---|---|---|
| F-01 | **Hardcoded secrets**: JWT signing key, database password, admin API key (app) and a service key (notify) committed to source | Gitleaks (2), Bandit B105 (2), manual | **Critical.** The signing key lets anyone forge a login for any user. It is in a public repo and baked into the image | Anyone can read, change or delete every customer's vulnerability data, and could impersonate a user to an auditor | Starter | **Fixed**: secrets are read from env or a mounted file, and startup fails if absent. **Residual:** the old values stay in git history and must be treated as burned (R-03) |
| F-02 | **SQL injection** in `/scans/search`: user text pasted into a SQL string | Semgrep (error), Bandit B608 (rated only *medium*), manual | **Critical.** I rate it above Bandit's label: sign-up is open, so the "attacker" needs only an email address | A single request could dump the whole database, including every user's password hash and every customer's findings | Starter | **Fixed**: bound parameters, LIKE wildcards escaped, length capped. 3 of 5 new tests fail on the old code |
| F-03 | **Broken access control**: search returned *all* users' scans, and `GET /scans/{id}` had no owner check (the update and delete routes did) | Manual only | **High.** Trivially exploitable by any account, and no scanner flags it | One customer can read another customer's unfixed vulnerabilities | Starter | **Fixed**: ownership enforced, others see 404. Test fails on old code |
| F-04 | **Plaintext passwords written to logs** on every login, successful or failed | Semgrep (2 warnings) | **High.** Logs are copied to monitoring tools and read by many people; users also mistype *other* sites' passwords here | A log reader obtains working credentials for every user | Starter | **Fixed**: only the username is logged. Test asserts the password never appears |
| F-05 | **Share links leak through the access log**: the server logged the full request line, `/share/<token>?password=...`, so anyone with log access could open live links and learn their passwords | Manual (found by running the server and reading its log) | **High.** It defeats the feature's two protections (secret URL and password) for anyone who reads logs | An auditor-facing report becomes readable by every engineer or tool with log access, for 24 hours | **New** | **Fixed**: log filter masks `/share/<token>` and `password=`. Verified end to end against a running server |
| F-06 | **Vulnerable Python dependencies** (`fastapi`, `starlette`, `python-multipart`, `anyio`, `python-jose`, `cryptography`) | pip-audit (65), Trivy | **High by count, Medium by reachability.** Many advisories concern form-upload and file-serving code this API does not use. I did not analyse all 65 individually: upgrading was cheaper than arguing | Denial of service on a public endpoint; theoretical data exposure | Starter | **Fixed**: upgraded; `cryptography` was unused and removed; `python-jose` replaced with PyJWT. pip-audit now clean. Note: my first PyJWT pin (2.10.1) itself had advisories, so I moved to 2.15.1 |
| F-07 | **Unsafe JWT handling**: `"none"` listed as an allowed algorithm, expiry and subject not required | Semgrep (error) | **Medium** (tool said error). I tested it: on `python-jose` 3.3.0 a forged `none` token is *not* accepted, it crashes with a 500 and a traceback. Still wrong, and one library upgrade from a real bypass | Information leak and error noise today; account takeover if the library behaviour changed | Starter | **Fixed**: algorithm pinned, `exp` and `sub` required. 6 tests cover forged, expired, wrong-key and wrong-algorithm tokens |
| F-08 | **Stack traces returned to clients** by the global error handler | Manual | **Medium.** Reveals file paths, library names and internals to attackers | Makes every other bug easier to exploit | Starter | **Fixed**: generic message to client, details to the server log |
| F-09 | **CORS reflects any origin** with credentials allowed | Manual | **Medium** (not High: login uses a header, not cookies, so a hostile site cannot ride a session) | Would become High if cookie login were ever added | Starter | **Fixed**: explicit allowlist from `CORS_ALLOWED_ORIGINS`, empty by default |
| F-10 | **Notification service has no authentication and calls any URL** it is given (SSRF) | Manual only | **High.** Anyone who can reach it can make it call internal addresses, such as cloud metadata endpoints | Possible theft of cloud credentials and internal network mapping | Starter | **Deferred** (R-01). Not exposed by the chart; needs a design decision |
| F-11 | **Notify sent its internal service key to every webhook URL**, and the key was hardcoded | Gitleaks, manual | **High.** The URL is chosen by the caller, so the caller could simply register their own server and collect the key | Credential leak to any third party | Starter | **Fixed**: header removed, constant deleted. Test fails on old code |
| F-12 | **Vulnerable Node dependencies** (`axios` 0.21.1, `express` 4.18.2 and transitives) | npm audit (11) | **Medium in practice.** npm rates `proxy-addr` *critical*, but that bug only matters when the app trusts a proxy header and notify does not, so I downgrade it to Low. `uuid` only matters if a caller-supplied buffer is passed; it was not | Denial of service on an internal service | Starter | **Fixed**: upgraded; `uuid` removed in favour of built-in `crypto.randomUUID`. 11 to 0 |
| F-13 | **Debian base-image packages**: 2 critical and 92 high, none with a vendor fix | Trivy | **Medium in practice** (critical/high by score). Most are in Kerberos, `util-linux`, `zlib` and `gzip` code the app never calls. The one library it does use, SQLite, is reachable only through SQL, which the app builds with bound parameters. I did not review each advisory in depth. Exploiting any of them would need an attacker to be inside the container first | Low today; rises if code execution is ever achieved elsewhere | Starter image | **Deferred** (R-02). The Python-tooling findings (`wheel`, `jaraco.context`) were removed by deleting `pip`, `setuptools` and `wheel` from the final image; they no longer appear in the re-scan |
| F-14 | **No brute-force protection on login, open self-registration, no password rules** | Manual | **Medium.** Combined with F-01 this made account takeover cheap; with F-01 fixed, guessing still works | Weak customer passwords can be guessed | Starter | **Deferred** (R-04) |
| F-15 | **Share password travels in the URL query string** | Manual (the brief requires it) | **Medium.** Appears in browser history, proxy and load-balancer logs | An outsider's chosen password is stored in places the company does not control | **New** | **Partly mitigated**: our own logs are redacted, no-store and no-referrer headers sent. Upstream proxy logs still see it (R-05) |
| F-16 | **Share-link weaknesses**: lockout counter lives in one process and resets on restart; an attacker holding a link can lock out the real recipient; no way to revoke a link early; error responses lacked no-store headers | Manual | **Medium to Low** | A shared report cannot be withdrawn before 24 hours; brute-force limits vanish on restart | **New** | Headers **Fixed**; the rest **Deferred** (R-05) |
| F-17 | **Helm chart**: image not pinned by digest; pull policy; "default namespace" ×4 | Checkov (6) | **Low.** Namespace findings are an artefact: Checkov renders without `--namespace`, which the install command supplies. Digest is only known at release time | None today | Starter (my chart) | Pull policy **Fixed**; digest **Deferred** to the release pipeline (R-07); namespace is a **false positive** |
| F-18 | `'bearer'` flagged as a hardcoded password | Bandit B105 (after) | **None.** It is the token-type label in the login response | None | Starter | **False positive**, no action |
| F-19 | **Secrets remain in git history** and will keep appearing in history scans | Gitleaks | **Medium.** Deleting a file does not delete its history; forks already exist | Anyone cloning the repo sees the old keys | Starter | **Deferred** (R-03): rotate, do not rewrite history |
| F-20 | **Data lives in an ephemeral SQLite file**: lost on every pod restart, one writer only, not encrypted at rest, no backups | Manual | **Medium.** An availability and integrity limit rather than an exploit | Findings and share links vanish on restart; a stolen volume would be readable | Starter | **Deferred** (R-06) |
| F-21 | **No security checks in the CI pipeline**: scans run by hand, so a vulnerable dependency or a new secret can merge unnoticed | Manual | **Medium.** This is why most of the above existed unnoticed | The same classes of bug would return | Starter | **Deferred** (R-08) |

## 5. Items that were checked and are fine

- Dockerfile: non-root user (UID 10001, confirmed with `id`), pinned base image digest, `HEALTHCHECK`, no
  secrets in layers. Trivy reported **0 misconfigurations and 0 secrets** in the image.
- Share tokens are 256-bit random values; only a hash is stored; passwords use bcrypt; unknown and expired
  links give an identical 404; only whitelisted scan fields are returned.
- Helm chart: no secret values, non-root, read-only filesystem, all capabilities dropped, network policy,
  resource limits. 90 Checkov checks pass.

## 6. Limits of this review

- Semgrep ran only on the 10 git-tracked source files with free community rules.
- I did not run a dynamic scan (for example OWASP ZAP) or a penetration test.
- Each of the 65 Python advisories was not analysed individually; a handful were reviewed for reachability.
- The Helm chart was linted and policy-checked but not deployed to a real cluster.

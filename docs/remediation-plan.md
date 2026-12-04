# Remediation Plan: what was not fixed, and why

Everything marked **Fixed** in `docs/findings.md` is in the git history, one commit per fix, with a
regression test. This document covers what was **not** fixed. For each item: the risk that remains, what
fixing it would take, what limits the damage meanwhile, and the honest reason it is still open.

Effort is for one engineer who knows the codebase.

| ID | Finding | Residual risk | Effort | Priority |
|---|---|---|---|---|
| R-01 | Notify service: no authentication, SSRF (F-10) | **High** if the service is ever reachable from untrusted networks, otherwise Medium | 1 day | Before any production use |
| R-02 | Base-image OS package CVEs (F-13) | Medium | 0.5 day for a rebuild routine; 2 to 3 days to move to a minimal image | Ongoing |
| R-03 | Old secrets in git history (F-01, F-19) | Medium | 2 hours plus a process | Before any production use |
| R-04 | Login throttling, open registration, password rules (F-14) | Medium | 1 to 2 days | Before external users |
| R-05 | Share-link limits (F-15, F-16) | Medium to Low | 1 to 2 days | Next sprint |
| R-06 | Ephemeral, unencrypted SQLite (F-20) | Medium | 3 to 5 days | Before production |
| R-07 | Helm image digest (F-17) | Low | 2 hours | With first release |
| R-08 | No security gates in CI (F-21) | Medium | 0.5 to 1 day | Next sprint |

## R-01 Notification service: no authentication, and it will call any URL

- **Residual risk.** Anyone who can send a request to the service can register a webhook pointing at an
  internal address (for example a cloud metadata endpoint) and have the service call it. The only change I
  made was to stop it sending its internal key to those URLs (F-11), which removed the credential leak but
  not the ability to reach internal targets.
- **What fixing it takes.** (1) A shared secret or signed token between the API and notify, checked on every
  route. (2) Validate webhook URLs: HTTPS only, resolve the hostname and refuse private, loopback and
  link-local addresses, re-check after redirects. (3) Sign each delivery with a per-webhook secret so
  receivers can verify it. About a day including tests.
- **Compensating controls today.** The Helm chart deploys only the API; notify is not part of it and no Ingress
  points at it. The API's network policy lets it talk to notify and to DNS, and nothing else. This holds only if
  whoever deploys notify keeps it off the internet.
- **Why it is still open.** The brief says the notification service needs no changes and it is not part of
  the deployment I was asked to build. The fix also needs a decision about how the two services
  authenticate, which belongs to the service owner. I limited myself to the two safe, self-contained fixes
  (dependency upgrades and the credential leak).

## R-02 Operating-system packages in the base image

- **Residual risk.** Trivy reports 2 critical and 92 high issues in Debian packages (Kerberos libraries,
  `util-linux`, `zlib`, `sqlite`, `gzip`). **None has a vendor fix available.** The app does not use the
  Kerberos libraries or `util-linux` tools and does not unzip untrusted files. It does use SQLite, but only
  with bound parameters, so an attacker cannot supply the SQL such a flaw would need. I did not review each
  advisory in depth, but I could not find a path from the internet to any of them. An attacker would need code
  execution first.
- **What fixing it takes.** There is nothing to patch today. Options: (a) rebuild weekly so fixes arrive as
  soon as Debian ships them; (b) move to a smaller base such as a distroless Python image, which removes
  most of these packages entirely, at the cost of harder debugging; (c) fail the pipeline only on fixable
  critical or high findings. Option (c) is a one-line setting; (a) and (b) are a few days.
- **Compensating controls.** Non-root user, read-only filesystem, all Linux capabilities dropped, no
  privilege escalation, network policy limiting traffic, `pip`, `setuptools` and `wheel` removed from the final
  image so an attacker cannot easily install tools.
- **Why it is still open.** It cannot be fixed by anything inside this repository. Hiding it by suppressing the
  findings would be dishonest, so the scan results keep them.

## R-03 Old secrets remain in git history

- **Residual risk.** The original JWT key, database password and API keys are still visible in the early commits,
  and the starter repository has already been forked. Anyone with the history can read them.
- **What fixing it takes.** **Rotate; do not rewrite history.** Rewriting would not remove copies already cloned
  or forked, and it breaks everyone's checkout. Generate new values in the secrets manager, deploy, and treat
  the old ones as public. Add a pre-commit secret scan so it cannot recur. Two hours plus a runbook.
- **Compensating controls.** The application no longer contains any secret and refuses to start without one.
  The old values were the starter project's placeholders and were never used in a real deployment.
- **Why it is still open.** There is no production environment here whose secrets I could rotate. This is a
  step for whoever deploys the service.

## R-04 Account protection

- **Residual risk.** Registration is open, there is no limit on login attempts, and passwords have no
  minimum length. An attacker can guess passwords at full speed, and anyone can create an account.
- **What fixing it takes.** A login attempt limit per account and per IP (a small rate-limit library, or
  at the ingress), a password policy, and a decision on whether registration should be invite-only. In a real
  deployment, replace local accounts with the company's single sign-on and multi-factor authentication, which
  removes this whole class of problem. One to two days for the limits; longer for SSO.
- **Compensating controls.** bcrypt password hashing, 30-minute tokens, and the share-link lockout. Ingress
  rate limiting can be added without code changes.
- **Why it is still open.** It is a product decision (who may register?) as much as a code change, and the
  right answer is SSO, which needs an identity provider I do not have.

## R-05 Share-link limits

- **Residual risk.** (a) The share password must be sent in the URL (the brief requires it), so web servers
  and load balancers in front of the app may log it. (b) The failed-attempt counter is in memory, so it resets
  on restart and is not shared between replicas. (c) A link cannot be withdrawn before it expires.
  (d) Someone who holds a link can lock the real recipient out by guessing wrongly five times.
- **What fixing it takes.** (a) Accept the password through a POST body or an `Authorization` header and keep
  the link itself secret-free. (b) Store counters in the database or Redis. (c) Add `DELETE /scans/{id}/share`
  and a list endpoint. (d) Add an IP component to the lockout and notify the owner. Plus an audit log of
  who opened which link. One to two days.
- **Compensating controls.** Links expire in 24 hours; tokens are 256-bit; our own access log is redacted;
  responses are non-cacheable and send no referrer; only a whitelist of scan fields is returned.
- **Why it is still open.** (a) is a requirement of the brief, so I documented it instead of changing the API
  contract. (b) to (d) need either shared storage or new endpoints, which I judged beyond the scope of a
  first version.

## R-06 Ephemeral, unencrypted SQLite

- **Residual risk.** Data disappears when the pod restarts, only one replica can run, and nothing is encrypted at
  rest or backed up.
- **What fixing it takes.** A managed PostgreSQL instance with encryption and backups, a connection string from
  the secrets manager, migrations (Alembic), and then more than one replica. Three to five days.
- **Compensating controls.** The chart limits the volume size and runs a single replica so writes are not
  corrupted. Fine for a prototype, not for production.
- **Why it is still open.** It is an architecture change, not a security patch, and no database is available
  to build against.

## R-07 Helm: image digest

- **Residual risk.** Low. The chart accepts `image.digest`; it is empty by default because the digest only
  exists after the image is built and pushed. A tag can be moved; a digest cannot.
- **What fixing it takes.** Have the release pipeline pass `--set image.digest=sha256:...` after pushing. Two hours.
- **Compensating controls.** Pull policy is now `Always` (fixed after the main re-scan). The base image inside the Dockerfile is already pinned by digest.
- **Why it is still open.** There is no registry or pipeline in this assignment to produce the digest.
  The "default namespace" findings are not real: the namespace is chosen at install time with `--namespace`.

## R-08 Security checks in CI

- **Residual risk.** The scans in this assignment were run by hand. Nothing stops a vulnerable dependency or a
  committed secret from merging tomorrow.
- **What fixing it takes.** Add jobs to `.github/workflows/ci.yml` for Semgrep, pip-audit, npm audit, Trivy
  (failing on *fixable* critical and high findings) and Gitleaks, plus Dependabot. Half a day.
- **Compensating controls.** `scripts/run-scans.sh` reproduces every scan with one command.
- **Why it is still open.** Time. It is the cheapest item here and the first thing I would do next.

## Order of work if this went to production

1. R-03 (rotate secrets) and R-01 (protect notify): both are quick and remove the highest-impact exposures.
2. R-04 and R-06: protect accounts and make the data durable.
3. R-08, then R-02: automate checking so the work above stays done.

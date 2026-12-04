# VulnTracker

A small system for managing vulnerability scan results, built as a security-engineering exercise.

- **`app/`**: Python/FastAPI REST API. Users log scan findings, track remediation and share a finding with an
  outsider through an expiring link.
- **`notify/`**: Node.js/Express notification service that sends webhook events when scans change.
- **`Dockerfile`**, **`helm/`**: container image and Kubernetes deployment for the API.
- **`docs/`**: security findings, remediation plan and executive summary.
- **`reports/`**: raw scanner output (see [Security scans](#security-scans)).

| Document | Read it for |
|---|---|
| [`docs/executive-summary.md`](docs/executive-summary.md) | Five-minute, non-technical view of risk before and after |
| [`docs/findings.md`](docs/findings.md) | Every finding with severity, business impact and status |
| [`docs/remediation-plan.md`](docs/remediation-plan.md) | What was not fixed, and why |

## Quick start

Requires Python **3.11**, Node.js 20+ and Docker.

```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

# The API refuses to start without a signing secret (>= 32 characters).
export SECRET_KEY="$(openssl rand -hex 32)"
cd app && uvicorn main:app --reload        # http://localhost:8000  (docs at /docs)
```

The API must be started from inside `app/` because its modules use bare imports.

Notification service (optional):

```bash
cd notify && npm install && npm start      # http://localhost:3001
```

## Tests

```bash
pytest tests/ -v                           # from the repo root; 50 tests
cd notify && npm test                      # 9 tests; stop a running notify service first (same port)
```

The Python tests set a throw-away `SECRET_KEY` themselves (`tests/conftest.py`) and use a temporary SQLite file.

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `SECRET_KEY` or `SECRET_KEY_FILE` | **yes** | none | JWT signing secret, at least 32 characters. The `_FILE` form reads it from a mounted file (preferred in production) |
| `PUBLIC_BASE_URL` | no | `http://localhost:8000` | Base of the `share_url` returned by the share endpoint |
| `DATABASE_URL` | no | `sqlite:///./vulntracker.db` | SQLAlchemy database URL |
| `NOTIFY_SERVICE_URL` | no | `http://localhost:3001` | Where scan events are sent |
| `CORS_ALLOWED_ORIGINS` | no | empty (no cross-origin access) | Comma-separated list of allowed browser origins |

## Shared Report Link

| Method | Path | Auth | Behaviour |
|---|---|---|---|
| `POST` | `/scans/{scan_id}/share` | Bearer token | Creates a link for one of **your own** scans. Optional body `{"password": "..."}` (8 to 72 bytes). Returns `201 {"share_url": "..."}` |
| `GET` | `/share/{token}` | none | Returns the scan if the link is valid and under 24 hours old. If the link has a password, add `?password=...` |

```bash
TOKEN=...   # from POST /auth/login
curl -s -X POST localhost:8000/scans/1/share -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' -d '{"password": "correct-horse"}'
curl -s "http://localhost:8000/share/<token>?password=correct-horse"
```

**`share_url` base: decision.** The URL is built from the `PUBLIC_BASE_URL` setting (default
`http://localhost:8000`), **not** from the incoming request's `Host` header. A `Host` header is chosen by the
caller, so trusting it would let an attacker make the API hand out links that point at their own server (host-header
injection). Set `PUBLIC_BASE_URL` to the real public address when deploying.

Security properties:

- The token is 256 bits from `secrets.token_urlsafe(32)`. **Only its SHA-256 hash is stored**, so a database leak does
  not reveal working links.
- Expiry is checked on the server on every request. Unknown, expired and orphaned links return the same `404`.
- Passwords are stored as bcrypt hashes. A missing password returns `401`, a wrong one `403`. After 5 wrong
  attempts a link is locked for 15 minutes (`429`).
- Only a whitelist of fields is returned. The owner and the internal remediation notes are never included.
- Every response from the public endpoint, errors included, carries `Cache-Control: no-store` and
  `Referrer-Policy: no-referrer`.
- Tokens and passwords are redacted from the server's access log.

Known limits (documented in [`docs/remediation-plan.md`](docs/remediation-plan.md), R-05): the password is sent in the
query string because the specification requires it; the lockout counter is in memory; links cannot be revoked early.

## Docker

Build and run the API from the repo root:

```bash
docker build -t vulntracker:1.0.0 .
docker run --rm -p 8000:8000 -e SECRET_KEY="$(openssl rand -hex 32)" vulntracker:1.0.0
```

Then open http://localhost:8000/docs. The image:

- uses a minimal base, `python:3.11-slim-bookworm`, **pinned by digest**, in a multi-stage build;
- runs as a non-root user (UID 10001) and has a `HEALTHCHECK` on `/health`;
- contains no secrets: `SECRET_KEY` is supplied at run time, and the app exits at start-up if it is missing;
- has `pip`, `setuptools` and `wheel` removed from the final stage;
- keeps its SQLite file in `/data` (ephemeral unless you mount a volume).

```bash
docker run --rm -p 8000:8000 -e SECRET_KEY="$(openssl rand -hex 32)" \
  -e PUBLIC_BASE_URL=https://vulntracker.example.com vulntracker:1.0.0
```

## Kubernetes (Helm)

```bash
helm lint helm/vulntracker
helm template vulntracker helm/vulntracker --namespace vulntracker
helm install vulntracker helm/vulntracker --namespace vulntracker --create-namespace \
  --set image.digest=sha256:<digest-from-your-registry> --set ingress.host=vulntracker.example.com
```

- **Secrets** come from a secrets manager (AWS Secrets Manager in the defaults) through an External Secrets Operator
  `ExternalSecret` (version 0.16 or later). They are mounted as **files**, and the app reads `SECRET_KEY_FILE`.
  No secret value appears in the chart or in an environment variable. Create the entry
  `vulntracker/prod` with a `secret_key` field first.
- **Network:** a `NetworkPolicy` allows ingress only from the ingress-controller namespace on port 8000, and egress only
  to DNS and the notification service.
- **Hardening:** non-root, read-only root filesystem, all capabilities dropped, no privilege escalation, seccomp
  `RuntimeDefault`, no service-account token, CPU and memory limits, health probes.
- **One replica:** SQLite allows a single writer. See R-06 before scaling.
- The chart does not deploy the notification service.

## Security scans

`scripts/run-scans.sh` runs every scan and writes raw JSON:

```bash
scripts/run-scans.sh                                   # before-fix results into reports/
IMAGE=vulntracker:fixed scripts/run-scans.sh reports/after
python3 scripts/summarize-scans.py reports/after       # counts
```

| Type | Tool | Output |
|---|---|---|
| SAST | Semgrep, Bandit | `sast.semgrep.json`, `sast.bandit.json` |
| SCA | pip-audit, npm audit | `sca.pip-audit.json`, `sca.npm-audit.json` |
| Container | Trivy | `container.trivy.json` |
| IaC | Checkov | `iac.checkov.json` |
| Secrets (bonus) | Gitleaks | `secrets.gitleaks.json` (values redacted) |

**Layout:** the files directly in `reports/` are the **baseline, taken before any fix** (git tag `scan-baseline`).
`reports/after/` holds the results after remediation. Tool choices are explained in
[`docs/findings.md`](docs/findings.md). `.gitleaks.toml` excludes only the `reports/` folder and one test fixture.

## Continuous integration

`.github/workflows/ci.yml` runs the Python tests on Python 3.11 and the Node tests on Node 20 for every push.
Security scanning is **not yet part of CI** (see R-08).

## Assumptions

- The brief allowed either the request host or a fixed URL for `share_url`; I chose a configurable fixed base (above).
- "Authenticated" does not mean "trusted": registration is open, so I rated bugs reachable by any logged-in user as
  reachable by the internet.
- Viewers of a share link see title, description, severity, status, CVE and component, but **not** remediation notes.
- The notification service was left functionally unchanged as the brief said, apart from dependency upgrades and
  removal of a credential leak.
- The scans were run against a locally built image; the Helm chart was linted and policy-checked but not deployed.

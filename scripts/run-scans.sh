#!/usr/bin/env bash
# Run all security scans and write raw JSON to an output directory.
#   scripts/run-scans.sh [outdir]          default outdir: reports
#   IMAGE=vulntracker:1.0.0 scripts/run-scans.sh reports/after
# Run from the repo root. Most scanners exit non-zero when they find issues, so
# this script records exit codes instead of stopping.
set -u
OUT="${1:-reports}"
IMAGE="${IMAGE:-vulntracker:1.0.0}"
PY="${PY:-python3.11}"
mkdir -p "$OUT"
ABS_OUT="$(cd "$OUT" && pwd)"
UIDGID="$(id -u):$(id -g)"
mkdir -p "$HOME/.cache/trivy-vt"

run() { # run <label> <command...>
  local label="$1"; shift
  echo; echo "== $label"
  "$@"; echo "   exit code: $? (non-zero is normal when findings exist)"
}

command -v pipx >/dev/null || { echo "pipx not found: sudo dnf install -y pipx && pipx ensurepath"; exit 1; }
command -v docker >/dev/null || { echo "docker not found"; exit 1; }

# --- SAST -------------------------------------------------------------------
run "SAST: Semgrep" pipx run --python "$PY" semgrep \
  --config p/python --config p/javascript --config p/secrets --config p/owasp-top-ten \
  --metrics=off --json -o "$ABS_OUT/sast.semgrep.json" app notify/src

run "SAST: Bandit" pipx run --python "$PY" bandit -r app -f json -o "$ABS_OUT/sast.bandit.json"

# --- SCA --------------------------------------------------------------------
run "SCA: pip-audit" pipx run --python "$PY" pip-audit -r requirements.txt \
  -f json -o "$ABS_OUT/sca.pip-audit.json"

echo; echo "== SCA: npm audit"
(cd notify && npm audit --json > "$ABS_OUT/sca.npm-audit.json"); echo "   exit code: $?"

# --- Container --------------------------------------------------------------
echo; echo "== Container: Trivy (image: $IMAGE)"
TAR="$(mktemp --suffix=.tar)"
docker save "$IMAGE" -o "$TAR" && \
docker run --rm --user "$UIDGID" --security-opt label=disable \
  -e TRIVY_CACHE_DIR=/tmp/trivy-cache \
  -v "$HOME/.cache/trivy-vt:/tmp/trivy-cache" \
  -v "$TAR:/image.tar:ro" -v "$ABS_OUT:/out" \
  aquasec/trivy:latest image --input /image.tar \
  --scanners vuln,secret,misconfig --format json -o /out/container.trivy.json
echo "   exit code: $?"; rm -f "$TAR"

# --- IaC --------------------------------------------------------------------
echo; echo "== IaC: Checkov (needs the helm binary)"
pipx run --python "$PY" checkov -d helm/vulntracker --framework helm -o json > "$ABS_OUT/iac.checkov.json"
echo "   exit code: $?"

# --- Secrets (bonus). --redact keeps the real secret values out of the report.
echo; echo "== Secrets: Gitleaks (git history, redacted)"
docker run --rm --user "$UIDGID" --security-opt label=disable \
  -v "$PWD:/repo" -v "$ABS_OUT:/out" \
  zricethezav/gitleaks:latest detect --source /repo --redact \
  --report-format json --report-path /out/secrets.gitleaks.json
echo "   exit code: $?"

echo; echo "== Done"; ls -la "$ABS_OUT"

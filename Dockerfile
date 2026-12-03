# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# VulnTracker API (FastAPI). Build from the repo root:
#   docker build -t vulntracker:1.0.0 .
#
# PINNING: replace the tag below with an immutable digest before release:
#   docker buildx imagetools inspect python:3.11-slim-bookworm   (or: skopeo inspect)
#   -> PYTHON_IMAGE=python:3.11-slim-bookworm@sha256:<digest>
# ---------------------------------------------------------------------------
ARG PYTHON_IMAGE=python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1

# ---- builder: resolve and install dependencies into an isolated venv --------
FROM ${PYTHON_IMAGE} AS builder
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY requirements.txt .
RUN pip install -r requirements.txt

# ---- runtime: no build tools, no pip cache, no root --------------------------
FROM ${PYTHON_IMAGE} AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    DATABASE_URL="sqlite:////data/vulntracker.db"

# Fixed numeric UID/GID so Kubernetes runAsNonRoot can verify it; no login shell.
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
 && mkdir /data && chown app:app /data

COPY --from=builder /opt/venv /opt/venv

# Remove the package-installation tooling from the final image: the app never needs it at
# runtime, and it is where several scanner findings (setuptools/wheel/pip) live.
RUN /usr/local/bin/python -m pip uninstall -y pip setuptools wheel \
 && /opt/venv/bin/python -m pip uninstall -y pip setuptools wheel

# The modules use bare imports, so app/ contents live directly in WORKDIR.
WORKDIR /app
COPY --chown=root:root app/ /app/

USER 10001:10001
VOLUME ["/data"]
EXPOSE 8000

# python is already in the image, curl is not.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]

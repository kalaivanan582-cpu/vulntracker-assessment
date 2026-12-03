"""Application configuration. No secrets live in source control.

Secrets are read from a file named by <NAME>_FILE (preferred: a volume mounted from
a secrets manager) or, for local development, from the <NAME> environment variable.
The app refuses to start if a required secret is missing.
"""
import os
from pathlib import Path

MIN_SECRET_KEY_LENGTH = 32


def _read_secret(name: str) -> str:
    file_path = os.environ.get(f"{name}_FILE")
    if file_path:
        value = Path(file_path).read_text(encoding="utf-8").strip()
    else:
        value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required secret: set {name}_FILE (preferred) or {name}")
    return value


SECRET_KEY = _read_secret("SECRET_KEY")
if len(SECRET_KEY) < MIN_SECRET_KEY_LENGTH:
    raise RuntimeError(f"SECRET_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./vulntracker.db")
NOTIFY_SERVICE_URL = os.environ.get("NOTIFY_SERVICE_URL", "http://localhost:3001")

# Base URL used to build share links. Deliberately NOT derived from the request
# Host header (host-header injection). Set PUBLIC_BASE_URL in real deployments.
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "http://localhost:8000").rstrip("/")

# Comma-separated list of browser origins allowed to call the API cross-origin.
# Empty (the default) means no cross-origin access.
CORS_ALLOWED_ORIGINS = [o.strip() for o in os.environ.get("CORS_ALLOWED_ORIGINS", "").split(",") if o.strip()]

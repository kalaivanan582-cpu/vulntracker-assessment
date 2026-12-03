"""Shared Report Link feature.

Security properties:
  * Token: 256 bits from `secrets.token_urlsafe(32)`; only its SHA-256 hash is stored.
  * Expiry (24h) is enforced server-side on every request.
  * Unknown, expired and orphaned tokens all return the same generic 404.
  * Optional password is stored as a bcrypt hash (never plaintext) and checked
    with bcrypt's constant-time verify.
  * Failed password attempts are throttled per link (in-memory, per process).
  * Only a whitelist of scan fields is returned (no owner_id, no remediation notes).
  * Every response from the public endpoint, including errors, is marked
    non-cacheable and sends no Referer.
  * Tokens and passwords never reach the logs: the uvicorn access log (which records
    the full request line, including the token path and ?password=) is redacted.
"""
import hashlib
import logging
import re
import secrets
import threading
import time
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response
from pydantic import BaseModel, field_validator
from sqlalchemy.orm import Session

import models
from auth import get_current_user, pwd_context
from config import PUBLIC_BASE_URL
from database import get_db

router = APIRouter()

SHARE_TTL = timedelta(hours=24)
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_WINDOW_SECONDS = 15 * 60
MIN_PASSWORD_LEN = 8
MAX_PASSWORD_BYTES = 72  # bcrypt ignores anything beyond 72 bytes

NO_STORE_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}

# --- log redaction -----------------------------------------------------------
_TOKEN_IN_PATH = re.compile(r"(/share/)[^/?\s\"]+")
_PASSWORD_IN_QUERY = re.compile(r"([?&]password=)[^&\s\"]*")


def redact_share_secrets(text: str) -> str:
    """Mask share tokens and passwords in a request line such as '/share/<token>?password=...'."""
    return _PASSWORD_IN_QUERY.sub(r"\1[REDACTED]", _TOKEN_IN_PATH.sub(r"\1[REDACTED]", text))


class RedactShareSecretsFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(
                redact_share_secrets(a) if isinstance(a, str) else a for a in record.args
            )
        elif isinstance(record.msg, str):
            record.msg = redact_share_secrets(record.msg)
        return True


def _install_log_redaction() -> None:
    logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, RedactShareSecretsFilter) for f in logger.filters):
        logger.addFilter(RedactShareSecretsFilter())


_install_log_redaction()

# --- lockout state -----------------------------------------------------------
# token_hash -> (failure_count, window_start_monotonic)
_failed_attempts: dict = {}
_failed_lock = threading.Lock()


def _error(status_code: int, detail: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail=detail, headers=NO_STORE_HEADERS)


def _not_found() -> HTTPException:
    return _error(404, "Share link not found or expired")


def _utcnow() -> datetime:
    """Naive UTC 'now'. Separate function so tests can patch the clock."""
    return datetime.utcnow()


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class ShareCreate(BaseModel):
    password: Optional[str] = None

    @field_validator("password")
    @classmethod
    def _check_password(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return value
        if len(value) < MIN_PASSWORD_LEN:
            raise ValueError(f"password must be at least {MIN_PASSWORD_LEN} characters")
        if len(value.encode("utf-8")) > MAX_PASSWORD_BYTES:
            raise ValueError(f"password must be at most {MAX_PASSWORD_BYTES} bytes")
        return value


class ShareOut(BaseModel):
    share_url: str


def _is_locked(token_hash: str) -> bool:
    with _failed_lock:
        entry = _failed_attempts.get(token_hash)
        if not entry:
            return False
        count, started = entry
        if time.monotonic() - started > LOCKOUT_WINDOW_SECONDS:
            del _failed_attempts[token_hash]
            return False
        return count >= MAX_FAILED_ATTEMPTS


def _record_failure(token_hash: str) -> None:
    with _failed_lock:
        count, started = _failed_attempts.get(token_hash, (0, time.monotonic()))
        if time.monotonic() - started > LOCKOUT_WINDOW_SECONDS:
            count, started = 0, time.monotonic()
        _failed_attempts[token_hash] = (count + 1, started)


def _clear_failures(token_hash: str) -> None:
    with _failed_lock:
        _failed_attempts.pop(token_hash, None)


@router.post("/scans/{scan_id}/share", response_model=ShareOut, status_code=201)
def create_share_link(
    scan_id: int,
    payload: Optional[ShareCreate] = Body(default=None),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    # Ownership check: users can only share their own scans. 404 (not 403) so
    # the existence of other users' scans is not revealed.
    scan = db.query(models.ScanResult).filter(
        models.ScanResult.id == scan_id,
        models.ScanResult.owner_id == current_user.id,
    ).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    token = secrets.token_urlsafe(32)
    password = payload.password if payload else None
    link = models.ShareLink(
        token_hash=_hash_token(token),
        scan_id=scan.id,
        created_by=current_user.id,
        password_hash=pwd_context.hash(password) if password else None,
        expires_at=_utcnow() + SHARE_TTL,
    )
    db.add(link)
    db.commit()
    return {"share_url": f"{PUBLIC_BASE_URL}/share/{token}"}


@router.get("/share/{token}")
def view_shared_scan(
    token: str,
    response: Response,
    password: Optional[str] = Query(default=None, max_length=256),
    db: Session = Depends(get_db),
):
    response.headers.update(NO_STORE_HEADERS)

    token_hash = _hash_token(token)
    link = db.query(models.ShareLink).filter(models.ShareLink.token_hash == token_hash).first()
    if not link or link.expires_at <= _utcnow():
        raise _not_found()

    if link.password_hash:
        if _is_locked(token_hash):
            raise _error(429, "Too many failed attempts, try again later")
        if password is None:
            raise _error(401, "Password required")
        ok = len(password.encode("utf-8")) <= MAX_PASSWORD_BYTES and pwd_context.verify(
            password, link.password_hash
        )
        if not ok:
            _record_failure(token_hash)
            raise _error(403, "Incorrect password")
        _clear_failures(token_hash)

    scan = db.query(models.ScanResult).filter(models.ScanResult.id == link.scan_id).first()
    if not scan:
        raise _not_found()

    # Explicit whitelist of fields; never return the ORM object wholesale.
    return {
        "id": scan.id,
        "title": scan.title,
        "description": scan.description,
        "severity": scan.severity,
        "status": scan.status,
        "cve_id": scan.cve_id,
        "affected_component": scan.affected_component,
        "created_at": scan.created_at,
        "expires_at": link.expires_at,
    }

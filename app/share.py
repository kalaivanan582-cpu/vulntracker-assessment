"""Shared Report Link feature.

Security properties:
  * Token: 256 bits from `secrets.token_urlsafe(32)`; only its SHA-256 hash is stored.
  * Expiry (24h) is enforced server-side on every request.
  * Unknown, expired and orphaned tokens all return the same generic 404.
  * Optional password is stored as a bcrypt hash (never plaintext) and checked
    with bcrypt's constant-time verify.
  * Failed password attempts are throttled per link (in-memory, per process).
  * Only a whitelist of scan fields is returned (no owner_id, no remediation notes).
  * Responses are marked non-cacheable and send no Referer.
  * Tokens and passwords are never logged.
"""
import hashlib
import secrets
import threading
import time
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response, status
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

def _not_found() -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Share link not found or expired")

# token_hash -> (failure_count, window_start_monotonic)
_failed_attempts: dict = {}
_failed_lock = threading.Lock()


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
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"

    token_hash = _hash_token(token)
    link = db.query(models.ShareLink).filter(models.ShareLink.token_hash == token_hash).first()
    if not link or link.expires_at <= _utcnow():
        raise _not_found()

    if link.password_hash:
        if _is_locked(token_hash):
            raise HTTPException(status_code=429, detail="Too many failed attempts, try again later")
        if password is None:
            raise HTTPException(status_code=401, detail="Password required")
        ok = len(password.encode("utf-8")) <= MAX_PASSWORD_BYTES and pwd_context.verify(
            password, link.password_hash
        )
        if not ok:
            _record_failure(token_hash)
            raise HTTPException(status_code=403, detail="Incorrect password")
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

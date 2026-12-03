import os
import sys
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

import share  # noqa: E402
from database import Base, get_db  # noqa: E402
from main import app  # noqa: E402
import models  # noqa: E402

TEST_DB_URL = "sqlite:///./test_share.db"
engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture(autouse=True)
def setup_db():
    # Own the dependency override for the duration of each test so this module
    # does not depend on (or break) test_api.py's override.
    previous = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override_get_db
    Base.metadata.create_all(bind=engine)
    share._failed_attempts.clear()
    yield
    Base.metadata.drop_all(bind=engine)
    if previous is not None:
        app.dependency_overrides[get_db] = previous
    else:
        app.dependency_overrides.pop(get_db, None)


client = TestClient(app, raise_server_exceptions=False)


def login(username="alice"):
    client.post("/auth/register", json={
        "username": username, "email": f"{username}@example.com", "password": "password123"})
    r = client.post("/auth/login", json={"username": username, "password": "password123"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def make_scan(headers):
    r = client.post("/scans", json={
        "title": "Test finding", "severity": "high", "affected_component": "api",
        "remediation_notes": "internal notes"}, headers=headers)
    return r.json()["id"]


def make_share(headers, scan_id, **body):
    r = client.post(f"/scans/{scan_id}/share", json=body or None, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()["share_url"]


def token_of(url):
    return url.rsplit("/", 1)[1]


def test_share_requires_auth():
    assert client.post("/scans/1/share").status_code in (401, 403)


def test_share_valid_link_returns_whitelisted_fields():
    h = login()
    url = make_share(h, make_scan(h))
    assert url.startswith("http://localhost:8000/share/")
    r = client.get(f"/share/{token_of(url)}")
    assert r.status_code == 200
    body = r.json()
    assert body["title"] == "Test finding"
    assert "owner_id" not in body and "remediation_notes" not in body
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["referrer-policy"] == "no-referrer"


def test_share_other_users_scan_returns_404():
    alice, bob = login("alice"), login("bob")
    scan_id = make_scan(alice)
    assert client.post(f"/scans/{scan_id}/share", headers=bob).status_code == 404


def test_share_unknown_token_returns_404():
    assert client.get("/share/not-a-real-token").status_code == 404


def test_share_expires_after_24h(monkeypatch):
    h = login()
    token = token_of(make_share(h, make_scan(h)))
    assert client.get(f"/share/{token}").status_code == 200
    real_now = share._utcnow()
    monkeypatch.setattr(share, "_utcnow", lambda: real_now + timedelta(hours=24, seconds=1))
    r = client.get(f"/share/{token}")
    assert r.status_code == 404
    # Expired and unknown must be indistinguishable
    assert r.json() == client.get("/share/not-a-real-token").json()


def test_share_token_not_stored_in_plaintext():
    h = login()
    token = token_of(make_share(h, make_scan(h), password="s3cretpass"))
    db = TestingSessionLocal()
    link = db.query(models.ShareLink).one()
    assert token not in (link.token_hash, link.password_hash)
    assert link.password_hash != "s3cretpass"
    assert len(link.token_hash) == 64
    db.close()


def test_share_password_missing_wrong_and_correct():
    h = login()
    token = token_of(make_share(h, make_scan(h), password="s3cretpass"))
    assert client.get(f"/share/{token}").status_code == 401
    assert client.get(f"/share/{token}", params={"password": "wrong-pass"}).status_code == 403
    assert client.get(f"/share/{token}", params={"password": "s3cretpass"}).status_code == 200


def test_share_password_lockout_after_repeated_failures():
    h = login()
    token = token_of(make_share(h, make_scan(h), password="s3cretpass"))
    for _ in range(share.MAX_FAILED_ATTEMPTS):
        assert client.get(f"/share/{token}", params={"password": "bad-guess"}).status_code == 403
    # Even the correct password is refused while locked out
    assert client.get(f"/share/{token}", params={"password": "s3cretpass"}).status_code == 429


def test_share_password_validation():
    h = login()
    scan_id = make_scan(h)
    assert client.post(f"/scans/{scan_id}/share", json={"password": "short"}, headers=h).status_code == 422
    assert client.post(f"/scans/{scan_id}/share", json={"password": "x" * 73}, headers=h).status_code == 422


def test_share_tokens_are_unique():
    h = login()
    scan_id = make_scan(h)
    assert make_share(h, scan_id) != make_share(h, scan_id)

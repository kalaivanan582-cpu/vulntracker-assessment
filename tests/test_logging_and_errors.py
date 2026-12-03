import logging

import main
from tests.helpers import register_and_login

SECRET_PASSWORD = "Sup3r-Secret-Pa55word"


def test_passwords_are_never_logged(api, caplog):
    caplog.set_level(logging.DEBUG)
    api.post("/auth/register", json={"username": "alice", "email": "a@example.com", "password": SECRET_PASSWORD})
    ok = api.post("/auth/login", json={"username": "alice", "password": SECRET_PASSWORD})
    bad = api.post("/auth/login", json={"username": "alice", "password": SECRET_PASSWORD + "-wrong"})
    assert ok.status_code == 200 and bad.status_code == 401
    assert SECRET_PASSWORD not in caplog.text
    assert "alice" in caplog.text  # the username is still logged for audit purposes


def test_unhandled_errors_do_not_leak_internals(api, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("super secret internal detail")

    headers = register_and_login(api, "alice")
    monkeypatch.setattr(main, "search_scans_by_query", boom)
    r = api.get("/scans/search", params={"q": "ab"}, headers=headers)
    assert r.status_code == 500
    assert r.json() == {"error": "Internal server error"}
    for leaked in ("super secret internal detail", "Traceback", "RuntimeError", "main.py"):
        assert leaked not in r.text

import logging

import share
from tests.helpers import make_scan, register_and_login

TOKEN = "8njV6yAp1QAMy4WgCoW_DlJ7vs-oB4RcGdWmTKxjuiM"
PASSWORD = "hunter2hunter2"


def _link(api, password=None):
    headers = register_and_login(api, "alice")
    body = {"password": password} if password else None
    r = api.post(f"/scans/{make_scan(api, headers)}/share", json=body, headers=headers)
    return r.json()["share_url"].rsplit("/", 1)[1]


def _assert_no_store(r):
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["referrer-policy"] == "no-referrer"


def test_error_responses_are_also_non_cacheable(api):
    token = _link(api, PASSWORD)
    _assert_no_store(api.get("/share/does-not-exist"))                                   # 404
    _assert_no_store(api.get(f"/share/{token}"))                                         # 401
    _assert_no_store(api.get(f"/share/{token}", params={"password": "wrong-pass"}))      # 403
    for _ in range(share.MAX_FAILED_ATTEMPTS):
        api.get(f"/share/{token}", params={"password": "wrong-pass"})
    locked = api.get(f"/share/{token}", params={"password": PASSWORD})                   # 429
    assert locked.status_code == 429
    _assert_no_store(locked)


def test_redact_removes_token_and_password():
    line = f"/share/{TOKEN}?password={PASSWORD}&x=1"
    out = share.redact_share_secrets(line)
    assert TOKEN not in out and PASSWORD not in out
    assert out == "/share/[REDACTED]?password=[REDACTED]&x=1"


def test_redact_leaves_other_paths_alone():
    assert share.redact_share_secrets("/scans/1/share") == "/scans/1/share"
    assert share.redact_share_secrets("/scans/search?q=password") == "/scans/search?q=password"


def test_uvicorn_access_log_line_is_redacted():
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:1234", "GET", f"/share/{TOKEN}?password={PASSWORD}", "1.1", 200), None,
    )
    assert share.RedactShareSecretsFilter().filter(record) is True
    message = record.getMessage()
    assert TOKEN not in message and PASSWORD not in message
    assert "/share/[REDACTED]?password=[REDACTED]" in message


def test_redaction_filter_is_installed_on_uvicorn_access_logger():
    filters = logging.getLogger("uvicorn.access").filters
    assert sum(isinstance(f, share.RedactShareSecretsFilter) for f in filters) == 1

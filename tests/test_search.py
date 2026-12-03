from tests.helpers import make_scan, register_and_login


def _search(api, headers, q):
    r = api.get("/scans/search", params={"q": q}, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def test_search_finds_own_scans(api):
    alice = register_and_login(api, "alice")
    make_scan(api, alice, title="SQL Injection in login")
    assert _search(api, alice, "sql")["count"] == 1


def test_search_never_returns_other_users_scans(api):
    alice = register_and_login(api, "alice")
    bob = register_and_login(api, "bob")
    make_scan(api, bob, title="Bob private finding")
    assert _search(api, alice, "Bob private")["count"] == 0
    assert _search(api, bob, "Bob private")["count"] == 1


def test_search_sql_injection_payloads_return_nothing(api):
    alice = register_and_login(api, "alice")
    bob = register_and_login(api, "bob")
    make_scan(api, bob, title="Bob private finding")
    for payload in ["' OR '1'='1", "' OR 1=1 --", "x%' OR owner_id > 0 --", "'; DROP TABLE scan_results; --"]:
        assert _search(api, alice, payload)["count"] == 0, payload
    # table still exists and Bob's data is intact
    assert _search(api, bob, "Bob private")["count"] == 1


def test_search_wildcards_are_literal(api):
    alice = register_and_login(api, "alice")
    make_scan(api, alice, title="Plain title")
    assert _search(api, alice, "%%")["count"] == 0
    assert _search(api, alice, "__")["count"] == 0


def test_search_rejects_too_short_and_too_long_queries(api):
    alice = register_and_login(api, "alice")
    assert api.get("/scans/search", params={"q": "a"}, headers=alice).status_code == 400
    assert api.get("/scans/search", params={"q": "a" * 101}, headers=alice).status_code == 400

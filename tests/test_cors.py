def test_arbitrary_origin_gets_no_cors_headers(api):
    r = api.get("/health", headers={"Origin": "https://evil.example"})
    assert r.status_code == 200
    assert "access-control-allow-origin" not in r.headers
    assert "access-control-allow-credentials" not in r.headers


def test_preflight_from_unlisted_origin_is_refused(api):
    r = api.options("/scans", headers={
        "Origin": "https://evil.example",
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "authorization",
    })
    assert "access-control-allow-origin" not in r.headers

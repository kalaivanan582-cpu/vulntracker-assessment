from tests.helpers import make_scan, register_and_login


def test_owner_can_read_own_scan(api):
    alice = register_and_login(api, "alice")
    scan_id = make_scan(api, alice)
    assert api.get(f"/scans/{scan_id}", headers=alice).status_code == 200


def test_user_cannot_read_another_users_scan(api):
    alice = register_and_login(api, "alice")
    bob = register_and_login(api, "bob")
    scan_id = make_scan(api, alice)
    assert api.get(f"/scans/{scan_id}", headers=bob).status_code == 404


def test_user_cannot_update_or_delete_another_users_scan(api):
    alice = register_and_login(api, "alice")
    bob = register_and_login(api, "bob")
    scan_id = make_scan(api, alice)
    assert api.patch(f"/scans/{scan_id}", json={"status": "resolved"}, headers=bob).status_code == 404
    assert api.delete(f"/scans/{scan_id}", headers=bob).status_code == 404
    assert api.get(f"/scans/{scan_id}", headers=alice).json()["status"] == "open"


def test_listing_only_shows_own_scans(api):
    alice = register_and_login(api, "alice")
    bob = register_and_login(api, "bob")
    make_scan(api, alice, title="Alice finding")
    assert api.get("/scans", headers=bob).json() == []


def test_unauthenticated_requests_are_rejected(api):
    assert api.get("/scans").status_code in (401, 403)
    assert api.get("/scans/1").status_code in (401, 403)
    assert api.get("/scans/search", params={"q": "ab"}).status_code in (401, 403)

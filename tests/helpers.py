def register_and_login(client, username="alice", password="password123"):
    client.post("/auth/register", json={
        "username": username, "email": f"{username}@example.com", "password": password})
    r = client.post("/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def make_scan(client, headers, title="Test finding", **extra):
    body = {"title": title, "severity": "high", "affected_component": "api"}
    body.update(extra)
    r = client.post("/scans", json=body, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()["id"]

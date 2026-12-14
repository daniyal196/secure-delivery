def test_login_ok(client):
    r = client.post("/login", json={"username": "alice", "password": "correct horse"})
    assert r.status_code == 200


def test_login_wrong_password(client):
    r = client.post("/login", json={"username": "alice", "password": "nope"})
    assert r.status_code == 401


def test_list_contracts_for_client(client):
    r = client.get("/contracts?client=acme")
    assert [c["title"] for c in r.get_json()] == ["NDA"]


def test_extract_text(client):
    r = client.post("/contracts/1/extract")
    assert "Mutual NDA" in r.get_json()["text"]

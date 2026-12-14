"""Regression tests: each one is an attack that worked before its fix."""


# B608: SQL built with f-strings
def test_login_sql_injection_does_not_bypass_password(client):
    r = client.post("/login", json={"username": "alice' --", "password": "anything"})
    assert r.status_code == 401


def test_client_filter_sql_injection_returns_nothing(client):
    r = client.get("/contracts", query_string={"client": "x' OR '1'='1"})
    assert r.get_json() == []

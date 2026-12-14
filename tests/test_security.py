"""Regression tests: each one is an attack that worked before its fix."""


# B608: SQL built with f-strings
def test_login_sql_injection_does_not_bypass_password(client):
    r = client.post("/login", json={"username": "alice' --", "password": "anything"})
    assert r.status_code == 401


def test_client_filter_sql_injection_returns_nothing(client):
    r = client.get("/contracts", query_string={"client": "x' OR '1'='1"})
    assert r.get_json() == []


def _set_filename(app, contract_id, filename):
    import sqlite3
    conn = sqlite3.connect(app.config["database"])
    conn.execute("UPDATE contracts SET filename = ? WHERE id = ?", (filename, contract_id))
    conn.commit()
    conn.close()


# B602: file read through a shell
def test_filename_cannot_run_commands(app, client, tmp_path):
    marker = tmp_path / "pwned"
    _set_filename(app, 1, f"acme-nda.txt; touch {marker}")
    client.post("/contracts/1/extract")
    assert not marker.exists()


# path traversal, found while fixing the above
def test_filename_cannot_escape_upload_folder(app, client, tmp_path):
    (tmp_path / "secret.txt").write_text("db password")
    _set_filename(app, 1, "../secret.txt")
    r = client.post("/contracts/1/extract")
    assert r.status_code == 400 and "db password" not in r.get_data(as_text=True)


# B506: yaml.load with the full loader
def test_config_cannot_run_code(tmp_path):
    import pytest
    import yaml

    from app import load_config
    marker = tmp_path / "pwned"
    cfg = tmp_path / "evil.yaml"
    cfg.write_text(f"x: !!python/object/apply:os.system ['touch {marker}']\n")
    with pytest.raises(yaml.YAMLError):
        load_config(cfg)
    assert not marker.exists()


# B324: unsalted MD5 password hashes
def _stored_hash(app, username):
    import sqlite3
    conn = sqlite3.connect(app.config["database"])
    h = conn.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()[0]
    conn.close()
    return h


def test_passwords_are_salted_and_slow(app):
    from app import hash_password
    assert hash_password("same") != hash_password("same")
    assert _stored_hash(app, "alice").startswith("scrypt$")


def test_legacy_md5_user_can_log_in_once_and_is_upgraded(app, client):
    import hashlib
    import sqlite3
    conn = sqlite3.connect(app.config["database"])
    conn.execute("INSERT INTO users (username, password_hash) VALUES ('bob', ?)",
                 (hashlib.md5(b"hunter2").hexdigest(),))
    conn.commit()
    conn.close()
    assert client.post("/login", json={"username": "bob", "password": "hunter2"}).status_code == 200
    assert _stored_hash(app, "bob").startswith("scrypt$")
    assert client.post("/login", json={"username": "bob", "password": "wrong"}).status_code == 401


# B105: secret key in the source code
def test_app_refuses_to_start_without_a_real_secret(monkeypatch):
    import pytest

    from app import create_app
    monkeypatch.delenv("CONTRACTS_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        create_app()
    monkeypatch.setenv("CONTRACTS_SECRET_KEY", "short")
    with pytest.raises(RuntimeError):
        create_app()


# B501 (TLS checks off) and server-side request forgery through webhooks
def _resolve_to(monkeypatch, ip):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))])


def _fake_post(monkeypatch, calls):
    import requests

    class R:
        status_code = 200
    monkeypatch.setattr(requests, "post", lambda *a, **k: calls.append(k) or R())


def test_webhook_rejects_plain_http(client, monkeypatch):
    calls = []
    _fake_post(monkeypatch, calls)
    _resolve_to(monkeypatch, "93.184.215.14")
    assert client.post("/webhooks/test", json={"url": "http://hooks.example.com/x"}).status_code == 400
    assert calls == []


def test_webhook_cannot_reach_cloud_metadata_or_internal_hosts(client, monkeypatch):
    calls = []
    _fake_post(monkeypatch, calls)
    for ip in ("169.254.169.254", "127.0.0.1", "10.0.0.5"):
        _resolve_to(monkeypatch, ip)
        r = client.post("/webhooks/test", json={"url": "https://looks-public.example.com/hook"})
        assert r.status_code == 400, ip
    assert calls == []


def test_webhook_to_public_https_host_verifies_tls(client, monkeypatch):
    calls = []
    _fake_post(monkeypatch, calls)
    _resolve_to(monkeypatch, "93.184.215.14")
    assert client.post("/webhooks/test", json={"url": "https://hooks.example.com/x"}).status_code == 200
    assert calls and calls[0].get("verify", True) is True and calls[0]["allow_redirects"] is False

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

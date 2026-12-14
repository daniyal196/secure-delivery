"""Contracts API: store contracts per client, extract their text, notify a webhook."""

import hashlib
import hmac
import ipaddress
import os
import socket
import sqlite3
from urllib.parse import urlsplit
from pathlib import Path

import requests
import yaml
from flask import Flask, g, jsonify, request

def load_config(path="config.yaml"):
    with open(path) as fh:
        return yaml.safe_load(fh)


SCRYPT = {"n": 2**14, "r": 8, "p": 1}


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> tuple[bool, bool]:
    """Return (matches, needs_rehash). Old unsalted MD5 hashes still verify
    once, so users are not locked out, and are replaced on that login."""
    if stored.startswith("scrypt$"):
        _, salt, _ = stored.split("$")
        return hmac.compare_digest(hash_password(password, bytes.fromhex(salt)), stored), False
    # legacy MD5 is only compared here, never written again
    legacy = hashlib.md5(password.encode()).hexdigest()  # nosec B324 - read-only check of old hashes, upgraded below
    return hmac.compare_digest(legacy, stored), True


def check_webhook_url(url: str) -> None:
    """Allow only https URLs whose host resolves to public addresses, so a
    webhook cannot be pointed at the cloud metadata service or the internal
    network (SSRF)."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("webhook URL must start with https://")
    infos = socket.getaddrinfo(parts.hostname, parts.port or 443, proto=socket.IPPROTO_TCP)
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ValueError(f"webhook host resolves to a non-public address ({ip})")


def create_app(config_path="config.yaml", **overrides):
    app = Flask(__name__)
    app.config.update(load_config(config_path))
    app.config.update(overrides)
    app.config["SECRET_KEY"] = overrides.get("SECRET_KEY") or os.environ.get("CONTRACTS_SECRET_KEY")
    if not app.config["SECRET_KEY"] or len(app.config["SECRET_KEY"]) < 32:
        raise RuntimeError("set CONTRACTS_SECRET_KEY to a random value of at least 32 characters")
    # a missing or huge timeout lets one slow webhook tie up a worker
    webhook_timeout = min(max(float(app.config.get("webhook_timeout") or 5), 1.0), 10.0)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["database"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    @app.post("/login")
    def login():
        data = request.get_json()
        row = db().execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (data["username"],)
        ).fetchone()
        ok, rehash = verify_password(data["password"], row["password_hash"]) if row else (False, False)
        if not ok:
            return jsonify(error="invalid credentials"), 401
        if rehash:
            db().execute("UPDATE users SET password_hash = ? WHERE id = ?",
                         (hash_password(data["password"]), row["id"]))
            db().commit()
        return jsonify(user_id=row["id"])

    @app.get("/contracts")
    def list_contracts():
        client = request.args.get("client", "")
        rows = db().execute("SELECT id, client, title FROM contracts WHERE client = ?", (client,)).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.post("/contracts/<int:contract_id>/extract")
    def extract(contract_id):
        row = db().execute("SELECT filename FROM contracts WHERE id = ?", (contract_id,)).fetchone()
        if row is None:
            return jsonify(error="not found"), 404
        base = Path(app.config["upload_dir"]).resolve()
        path = (base / row["filename"]).resolve()
        if base not in path.parents:
            return jsonify(error="invalid file"), 400
        if not path.is_file():
            return jsonify(error="file missing"), 404
        return jsonify(text=path.read_text(encoding="utf-8", errors="replace"))

    @app.post("/webhooks/test")
    def test_webhook():
        url = request.get_json()["url"]
        try:
            check_webhook_url(url)
        except (ValueError, socket.gaierror) as e:
            return jsonify(error=str(e)), 400
        r = requests.post(url, json={"event": "test"}, timeout=webhook_timeout, allow_redirects=False)
        return jsonify(status=r.status_code)

    return app


def init_db(path):
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT);
        CREATE TABLE IF NOT EXISTS contracts (id INTEGER PRIMARY KEY, client TEXT, title TEXT, filename TEXT);
        """
    )
    conn.commit()
    return conn


if __name__ == "__main__":
    # Local development only. In production run behind gunicorn; the debugger
    # stays off because it allows code execution from the browser.
    create_app().run(host=os.environ.get("CONTRACTS_HOST", "127.0.0.1"), port=8000, debug=False)

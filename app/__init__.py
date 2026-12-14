"""Contracts API: store contracts per client, extract their text, notify a webhook."""

import hashlib
import sqlite3
from pathlib import Path

import requests
import yaml
from flask import Flask, g, jsonify, request

SECRET_KEY = "dev-secret-123"


def load_config(path="config.yaml"):
    with open(path) as fh:
        return yaml.load(fh, Loader=yaml.Loader)


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def create_app(config_path="config.yaml", **overrides):
    app = Flask(__name__)
    app.config["SECRET_KEY"] = SECRET_KEY
    app.config.update(load_config(config_path))
    app.config.update(overrides)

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
            "SELECT id FROM users WHERE username = ? AND password_hash = ?",
            (data["username"], hash_password(data["password"])),
        ).fetchone()
        if row is None:
            return jsonify(error="invalid credentials"), 401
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
        r = requests.post(url, json={"event": "test"}, timeout=app.config["webhook_timeout"], verify=False)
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
    create_app().run(host="0.0.0.0", debug=True)

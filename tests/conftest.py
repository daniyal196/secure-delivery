import pytest

from app import create_app, hash_password, init_db


@pytest.fixture
def app(tmp_path):
    db = tmp_path / "t.db"
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    (uploads / "acme-nda.txt").write_text("Mutual NDA between Acme and Northwind.")
    conn = init_db(db)
    conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", ("alice", hash_password("correct horse")))
    conn.executemany("INSERT INTO contracts (client, title, filename) VALUES (?, ?, ?)", [
        ("acme", "NDA", "acme-nda.txt"),
        ("globex", "Share purchase agreement", "globex-spa.txt"),
    ])
    conn.commit()
    conn.close()
    return create_app(database=str(db), upload_dir=str(uploads), SECRET_KEY="t" * 32)


@pytest.fixture
def client(app):
    return app.test_client()

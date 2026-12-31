import sqlite3
import pytest
from app import create_app


@pytest.fixture
def setup(tmp_path):
    path = str(tmp_path / "t.db")
    client = create_app(path).test_client()
    user = {"username": "ravi", "password": "Strong@123"}
    assert client.post("/api/register", json=user).status_code == 201
    token = client.post("/api/login", json=user).get_json()["capability"]
    return client, path, {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize("attack", [
    "' OR 1=1 --", "admin'--", "' UNION SELECT * FROM users",
    "x'; DROP TABLE users", "' or 'a'='a", "1 AND SLEEP(5)", "'/**/OR/**/1=1"])
def test_injection_blocked(setup, attack):
    client, _, _ = setup
    r = client.post("/api/login", json={"username": attack, "password": "x"})
    assert r.status_code == 403


def test_secret_is_encrypted(setup):
    client, path, auth = setup
    assert client.post("/api/secret", json={"secret": "my pin 4321"}, headers=auth).status_code == 200
    assert client.get("/api/secret", headers=auth).get_json()["secret"] == "my pin 4321"
    with sqlite3.connect(path) as con:
        assert b"4321" not in con.execute("SELECT data FROM secrets").fetchone()[0]
        assert "Strong@123" not in con.execute("SELECT password_hash FROM users").fetchone()[0]


def test_bad_capability(setup):
    client, _, auth = setup
    assert client.get("/api/secret").status_code == 401
    assert client.get("/api/secret", headers={"Authorization": auth["Authorization"] + "0"}).status_code == 401

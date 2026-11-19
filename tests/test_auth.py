from datetime import UTC, datetime, timedelta

import jwt
import pytest

from app import cli
from app.config import settings
from app.security import create_token, decode_token
from db.models import AuditLog, User


def test_register_login_me_flow(client, db):
    r = client.post("/api/auth/register", json={"email": " Student@Example.COM ", "password": "longenough1"})
    assert r.status_code == 201 and r.json() == {"id": 1, "email": "student@example.com", "role": "user"}
    stored = db.get(User, 1)
    assert stored.password_hash.startswith("$2") and "longenough1" not in stored.password_hash  # bcrypt hash only
    token = client.post("/api/auth/login", json={"email": "student@example.com", "password": "longenough1"}).json()["access_token"]
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).json()["email"] == "student@example.com"
    client.cookies.clear()  # the login above also set a cookie; drop it to test "no credentials"
    assert client.get("/api/auth/me").status_code == 401


@pytest.mark.parametrize("email,password,status", [
    ("not-an-email", "longenough1", 422), ("a@b.example", "short", 422), ("a@b.example", "x" * 80, 422)])
def test_register_validation(client, email, password, status):
    assert client.post("/api/auth/register", json={"email": email, "password": password}).status_code == status


def test_duplicate_registration_and_no_self_promotion(client, db):
    ok = {"email": "a@b.example", "password": "longenough1", "role": "admin"}  # extra field must be ignored
    assert client.post("/api/auth/register", json=ok).status_code == 201
    assert db.get(User, 1).role == "user"
    assert client.post("/api/auth/register", json=ok).status_code == 409


def test_login_errors_are_identical_for_unknown_user_and_wrong_password(client, make_user):
    make_user()
    wrong = client.post("/api/auth/login", json={"email": "user@example.com", "password": "nope-nope"})
    unknown = client.post("/api/auth/login", json={"email": "ghost@example.com", "password": "nope-nope"})
    assert wrong.status_code == unknown.status_code == 401 and wrong.json() == unknown.json()


def test_inactive_user_cannot_login(client, make_user):
    make_user(active=False)
    assert client.post("/api/auth/login", json={"email": "user@example.com", "password": "correct horse"}).status_code == 401


def test_token_attacks_are_rejected(client, make_user, db):
    user = make_user()
    good = create_token(user)
    assert decode_token(good)["sub"] == str(user.id)
    now = datetime.now(UTC)
    claims = {"sub": "1", "role": "admin", "iat": now, "exp": now + timedelta(hours=1)}
    assert decode_token(jwt.encode({**claims, "exp": now - timedelta(minutes=1)}, settings.jwt_secret, "HS256")) is None  # expired
    assert decode_token(jwt.encode(claims, "another-secret", "HS256")) is None                                              # wrong key
    assert decode_token(jwt.encode(claims, None, "none")) is None                                                          # alg=none
    assert decode_token(good[:-3] + "xyz") is None                                                                         # tampered
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_role_comes_from_the_database_not_the_token(client, make_user):
    user = make_user()
    forged = jwt.encode({"sub": str(user.id), "role": "admin", "exp": datetime.now(UTC) + timedelta(hours=1)},
                        settings.jwt_secret, "HS256")  # attacker knows the secret in this hypothetical
    assert client.get("/api/admin/stats", headers={"Authorization": f"Bearer {forged}"}).status_code == 403


def test_admin_endpoint_access_levels(client, make_user, login):
    make_user("u@example.com")
    make_user("admin@example.com", role="admin")
    assert client.get("/api/admin/stats").status_code == 401
    assert client.get("/api/admin/stats", headers=login("u@example.com")).status_code == 403
    assert client.get("/api/admin/stats", headers=login("admin@example.com")).status_code == 200


def test_cookie_sessions_require_csrf_header_on_writes(client, make_user):
    make_user()
    client.post("/api/auth/login", json={"email": "user@example.com", "password": "correct horse"})
    assert "access_token" in client.cookies
    assert client.get("/api/auth/me").status_code == 200                                    # reads work with the cookie
    body = {"content": "http://example.com/x", "input_type": "link"}
    assert client.post("/api/scans", json=body).status_code == 403                           # forged cross-site POST
    assert client.post("/api/scans", json=body, headers={"X-Requested-With": "ScamShield"}).status_code == 202
    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").status_code == 401


def test_login_is_rate_limited(client, make_user):
    make_user()
    codes = [client.post("/api/auth/login", json={"email": "user@example.com", "password": "wrong-pass"}).status_code
             for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]
    assert client.post("/api/auth/login", json={"email": "x@y.example", "password": "p"}).headers["retry-after"]


def test_audit_log_never_contains_passwords(client, make_user, db):
    make_user()
    client.post("/api/auth/login", json={"email": "user@example.com", "password": "correct horse"})
    client.post("/api/auth/login", json={"email": "user@example.com", "password": "bad password!"})
    entries = db.query(AuditLog).all()
    assert [e.action for e in entries] == ["login", "login_failed"]
    assert all("password" not in (e.detail or "") and "correct horse" not in (e.detail or "") for e in entries)


def test_security_headers_present(client):
    h = client.get("/health").headers
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY" and h["referrer-policy"] == "no-referrer"
    assert client.get("/health").status_code == 200


def test_cli_create_admin(session_factory, monkeypatch, db):
    monkeypatch.setattr(cli, "SessionLocal", session_factory)
    assert cli.create_admin("Boss@Example.com", "a-long-password") == 0
    assert db.query(User).one().role == "admin"
    assert cli.create_admin("boss@example.com", "a-long-password") == 1        # duplicate
    assert cli.create_admin("bad", "a-long-password") == 1 and cli.create_admin("x@y.example", "short") == 1

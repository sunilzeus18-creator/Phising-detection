import pytest
from pydantic import ValidationError

import app.auth as auth
from app.auth import AuthPayload, SignUpPayload, _verify_password, password_hasher


def test_auth_payload_normalizes_email_and_removes_null_bytes():
    payload = AuthPayload.model_validate(
        {"email": " Person@Example.com ", "password": "Secret\x00Password"}
    )
    assert payload.email == "person@example.com"
    assert payload.password == "SecretPassword"


@pytest.mark.parametrize(
    "payload",
    [
        {"email": "not-an-email", "password": "StrongPassword1!"},
        {"email": "person@example.com", "password": 123456789012},
        {"email": "person@example.com", "password": "short"},
        {"email": "person@example.com", "password": "NoNumberOrSymbol"},
    ],
)
def test_signup_rejects_malformed_or_weak_credentials(payload):
    with pytest.raises(ValidationError):
        SignUpPayload.model_validate(payload)


def test_argon_password_verification():
    encoded = password_hasher.hash("CorrectHorse1!")
    assert _verify_password("CorrectHorse1!", encoded)
    assert not _verify_password("incorrect", encoded)


def test_rate_limit_window_and_lock_are_five_minutes(monkeypatch):
    calls = []

    class RedisStub:
        def eval(self, *args):
            calls.append(args)
            return 1

    monkeypatch.setattr(auth, "redis_client", RedisStub())
    monkeypatch.setattr(auth.time, "time", lambda: 1_000)
    monkeypatch.setattr(auth.secrets, "token_hex", lambda _: "nonce")

    assert auth._reserve_attempt("127.0.0.1", "person@example.com") == "1000000:nonce"
    reserve_call = calls[0]
    assert reserve_call[-4] == 700_000
    assert reserve_call[-1] == 300

    auth._record_failure("127.0.0.1", "person@example.com")
    assert len(calls) == 3
    assert all(call[-1] == 300 for call in calls[1:])


def test_http_login_refresh_and_logout_lifecycle(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import app.storage as storage
    from app.main import app

    db_path = tmp_path / "auth_test.db"
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    storage.Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    class FakeRedis:
        def __init__(self):
            self.revoked = {}

        def eval(self, script, numkeys, *args):
            return 1

        def setex(self, key, ttl, value):
            self.revoked[key] = value
            return True

        def exists(self, key):
            return 1 if key in self.revoked else 0

    fake_redis = FakeRedis()
    monkeypatch.setattr(auth, "redis_client", fake_redis)
    monkeypatch.setattr(auth, "Session", session_factory)
    monkeypatch.setattr(storage, "Session", session_factory)

    client = TestClient(app)
    signup_resp = client.post(
        "/api/v1/auth/signup",
        json={"email": "signout-user@example.com", "password": "StrongPassword1!"},
    )
    assert signup_resp.status_code == 202

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "signout-user@example.com", "password": "StrongPassword1!"},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    csrf = client.cookies.get("csrf_token")
    assert csrf
    assert client.cookies.get("refresh_token")

    # Logout with valid Bearer + CSRF token succeeds over HTTP and revokes session
    logout_resp = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {token}", "X-CSRF-Token": csrf},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json() == {"ok": True}

    # Revoked access token is rejected on /me
    me_resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 401

    # Deleted/revoked refresh token cannot refresh session
    refresh_resp = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert refresh_resp.status_code in (401, 403)

    # Unauthenticated logout with no cookies/token returns 401
    anon_client = TestClient(app)
    assert anon_client.post("/api/v1/auth/logout").status_code == 401

    engine.dispose()


def test_logout_with_expired_bearer_still_revokes_refresh_cookie(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import app.storage as storage
    from app.main import app

    db_path = tmp_path / "auth_expired_test.db"
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    storage.Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    class FakeRedis:
        def eval(self, script, numkeys, *args):
            return 1

        def setex(self, key, ttl, value):
            return True

        def exists(self, key):
            return 0

    monkeypatch.setattr(auth, "redis_client", FakeRedis())
    monkeypatch.setattr(auth, "Session", session_factory)
    monkeypatch.setattr(storage, "Session", session_factory)

    client = TestClient(app)
    client.post(
        "/api/v1/auth/signup",
        json={"email": "expired-token@example.com", "password": "StrongPassword1!"},
    )
    client.post(
        "/api/v1/auth/login",
        json={"email": "expired-token@example.com", "password": "StrongPassword1!"},
    )
    csrf = client.cookies.get("csrf_token")
    assert csrf

    # Expired/invalid Bearer token + matching CSRF cookie still clears cookies and revokes refresh token
    logout_resp = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": "Bearer expired.or.invalid", "X-CSRF-Token": csrf},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json() == {"ok": True}
    set_cookies = "\n".join(logout_resp.headers.get_list("set-cookie"))
    assert "refresh_token=" in set_cookies
    assert "csrf_token=" in set_cookies

    engine.dispose()

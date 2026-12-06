import hashlib
import hmac
import os
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Annotated

import redis
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from .storage import RefreshToken, Session, User

ACCESS_SECONDS = 15 * 60
REFRESH_SECONDS = 30 * 24 * 60 * 60
AUTH_ERROR = "Invalid credentials or access denied"
JWT_ISSUER = os.getenv("JWT_ISSUER", "phishguard")
JWT_AUDIENCE = os.getenv("JWT_AUDIENCE", "phishguard-web")
JWT_SECRET = os.getenv("JWT_SECRET") or secrets.token_urlsafe(48)
if len(JWT_SECRET.encode("utf-8")) < 32:
    raise RuntimeError("JWT_SECRET must contain at least 256 bits")

redis_client = redis.Redis.from_url(
    os.getenv("REDIS_URL", "redis://localhost:6379/0"),
    decode_responses=True,
    socket_connect_timeout=2,
    socket_timeout=2,
)
password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
DUMMY_PASSWORD_HASH = password_hasher.hash(secrets.token_urlsafe(32))
bearer = HTTPBearer(auto_error=False)
router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


class AuthPayload(BaseModel):
    email: EmailStr = Field(max_length=128)
    password: str = Field(strict=True, min_length=1, max_length=128)

    @field_validator("email", mode="before")
    @classmethod
    def clean_email(cls, value: object) -> object:
        if not isinstance(value, str):
            raise ValueError("email must be a string")
        return value.replace("\x00", "").strip()

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        normalized = str(value).lower()
        if len(normalized) > 128:
            raise ValueError("email is too long")
        return normalized

    @field_validator("password", mode="before")
    @classmethod
    def clean_password(cls, value: object) -> object:
        if not isinstance(value, str):
            raise ValueError("password must be a string")
        return value.replace("\x00", "")


class SignUpPayload(AuthPayload):
    password: str = Field(strict=True, min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        if not (
            any(char.islower() for char in value)
            and any(char.isupper() for char in value)
            and any(char.isdigit() for char in value)
            and any(not char.isalnum() for char in value)
        ):
            raise ValueError("password does not meet strength requirements")
        return value


class PasswordChangePayload(BaseModel):
    current_password: str = Field(strict=True, min_length=1, max_length=128)
    new_password: str = Field(strict=True, min_length=12, max_length=128)

    @field_validator("current_password", "new_password", mode="before")
    @classmethod
    def clean_passwords(cls, value: object) -> object:
        if not isinstance(value, str):
            raise ValueError("password must be a string")
        return value.replace("\x00", "")

    @field_validator("new_password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        if not (
            any(char.islower() for char in value)
            and any(char.isupper() for char in value)
            and any(char.isdigit() for char in value)
            and any(not char.isalnum() for char in value)
        ):
            raise ValueError("password does not meet strength requirements")
        return value


@dataclass(frozen=True)
class CurrentUser:
    id: str
    email: str
    role: str
    token_jti: str
    token_exp: int


def _redis_call(operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except redis.RedisError as exc:
        raise HTTPException(503, "Authentication service temporarily unavailable") from exc


def _opaque_key(prefix: str, identifier: str) -> str:
    digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
    return f"phishguard:{prefix}:{digest}"


_RATE_RESERVE = """
for i = 1, 3, 2 do
  redis.call('ZREMRANGEBYSCORE', KEYS[i], '-inf', ARGV[1])
  if redis.call('EXISTS', KEYS[i + 1]) == 1 or redis.call('ZCARD', KEYS[i]) >= 5 then
    return 0
  end
end
for i = 1, 3, 2 do
  redis.call('ZADD', KEYS[i], ARGV[2], ARGV[3])
  redis.call('EXPIRE', KEYS[i], ARGV[4])
end
return 1
"""

_RATE_WINDOW_SECONDS = 5 * 60
_RATE_WINDOW_MILLISECONDS = _RATE_WINDOW_SECONDS * 1000

_RATE_FAILURE = """
local failures = redis.call('INCR', KEYS[2])
redis.call('EXPIRE', KEYS[2], 86400)
if failures >= 5 then
  redis.call('SET', KEYS[1], '1', 'EX', ARGV[1])
end
return failures
"""

_RATE_SUCCESS = """
redis.call('ZREM', KEYS[1], ARGV[1])
redis.call('ZREM', KEYS[2], ARGV[1])
redis.call('DEL', KEYS[3], KEYS[4])
return 1
"""


def _rate_keys(ip: str, email: str, prefix: str = "login"):
    return (
        (_opaque_key(f"{prefix}:ip:attempts", ip), _opaque_key(f"{prefix}:ip:lock", ip), _opaque_key(f"{prefix}:ip:failures", ip)),
        (_opaque_key(f"{prefix}:email:attempts", email), _opaque_key(f"{prefix}:email:lock", email), _opaque_key(f"{prefix}:email:failures", email)),
    )


def _reserve_attempt(ip: str, email: str, prefix: str = "login") -> str | None:
    now = int(time.time() * 1000)
    member = f"{now}:{secrets.token_hex(8)}"
    ip_keys, email_keys = _rate_keys(ip, email, prefix)
    reserved = _redis_call(
        redis_client.eval,
        _RATE_RESERVE,
        4,
        ip_keys[0],
        ip_keys[1],
        email_keys[0],
        email_keys[1],
        now - _RATE_WINDOW_MILLISECONDS,
        now,
        member,
        _RATE_WINDOW_SECONDS,
    )
    return member if reserved else None


def _record_failure(ip: str, email: str, prefix: str = "login") -> None:
    for _, lock, failures in _rate_keys(ip, email, prefix):
        _redis_call(
            redis_client.eval,
            _RATE_FAILURE,
            2,
            lock,
            failures,
            _RATE_WINDOW_SECONDS,
        )


def _release_success(ip: str, email: str, member: str) -> None:
    ip_keys, account_keys = _rate_keys(ip, email)
    _redis_call(
        redis_client.eval,
        _RATE_SUCCESS,
        4,
        ip_keys[0],
        account_keys[0],
        account_keys[1],
        account_keys[2],
        member,
    )


def _verify_password(password: str, encoded: str) -> bool:
    try:
        return password_hasher.verify(encoded, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def _make_access_token(user: User) -> tuple[str, str, int]:
    now = int(time.time())
    jti = uuid.uuid4().hex
    expires = now + ACCESS_SECONDS
    token = jwt.encode(
        {
            "sub": user.id,
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "iat": now,
            "exp": expires,
            "jti": jti,
            "ver": user.token_version,
        },
        JWT_SECRET,
        algorithm="HS256",
    )
    return token, jti, expires


def _cookie_secure(request: Request) -> bool:
    explicit = os.getenv("AUTH_COOKIE_SECURE")
    if explicit is not None:
        return explicit.strip().lower() in {"1", "true", "yes", "on"}
    forwarded = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if forwarded:
        return forwarded == "https"
    return request.url.scheme == "https"


def _set_auth_cookies(response: Response, raw_refresh: str, csrf_token: str, *, secure: bool) -> None:
    response.set_cookie(
        "refresh_token",
        raw_refresh,
        max_age=REFRESH_SECONDS,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/api/v1/auth",
    )
    response.set_cookie(
        "csrf_token",
        csrf_token,
        max_age=REFRESH_SECONDS,
        httponly=False,
        secure=secure,
        samesite="strict",
        path="/",
    )


def _issue_session(request: Request, response: Response, user: User, family_id: str | None = None) -> dict:
    raw_refresh = secrets.token_urlsafe(48)
    now = datetime.now(timezone.utc)
    with Session() as session:
        session.add(
            RefreshToken(
                token_hash=hashlib.sha256(raw_refresh.encode()).hexdigest(),
                user_id=user.id,
                family_id=family_id or uuid.uuid4().hex,
                expires_at=now + timedelta(seconds=REFRESH_SECONDS),
            )
        )
        session.commit()
    access_token, _, _ = _make_access_token(user)
    csrf_token = secrets.token_urlsafe(32)
    _set_auth_cookies(response, raw_refresh, csrf_token, secure=_cookie_secure(request))
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_SECONDS,
        "user": {"id": user.id, "email": user.email, "role": user.role},
    }


def _validate_csrf(request: Request, x_csrf_token: str | None) -> None:
    cookie = request.cookies.get("csrf_token")
    if not cookie or not x_csrf_token or not hmac.compare_digest(cookie, x_csrf_token):
        raise HTTPException(403, "CSRF validation failed")


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _uniform_delay(started: float) -> None:
    remaining = 0.25 - (time.monotonic() - started)
    if remaining > 0:
        time.sleep(remaining)


@router.post("/signup", status_code=202)
def signup(payload: SignUpPayload, request: Request):
    started = time.monotonic()
    ip = _client_ip(request)
    reservation = _reserve_attempt(ip, payload.email, "signup")
    if reservation:
        password_hash = password_hasher.hash(payload.password)
        with Session() as session:
            existing = session.scalar(select(User.id).where(User.email == payload.email))
            if existing is None:
                session.add(User(email=payload.email, password_hash=password_hash, role="user"))
                try:
                    session.commit()
                except IntegrityError:
                    session.rollback()
        _record_failure(ip, payload.email, "signup")
    _uniform_delay(started)
    return {"message": "If an account can be created, continue by signing in."}


@router.post("/login")
def login(payload: AuthPayload, request: Request, response: Response):
    started = time.monotonic()
    ip = _client_ip(request)
    reservation = _reserve_attempt(ip, payload.email)
    with Session() as session:
        user = session.scalar(select(User).where(User.email == payload.email))
    encoded = user.password_hash if user else DUMMY_PASSWORD_HASH
    valid_password = _verify_password(payload.password, encoded)
    if not reservation or not user or not valid_password:
        if reservation:
            _record_failure(ip, payload.email)
        _uniform_delay(started)
        raise HTTPException(401, AUTH_ERROR)
    _release_success(ip, payload.email, reservation)
    result = _issue_session(request, response, user)
    _uniform_delay(started)
    return result


@router.post("/refresh")
def refresh(request: Request, response: Response, x_csrf_token: Annotated[str | None, Header()] = None):
    _validate_csrf(request, x_csrf_token)
    raw_token = request.cookies.get("refresh_token")
    if not raw_token:
        raise HTTPException(401, AUTH_ERROR)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    now = datetime.now(timezone.utc)
    with Session() as session:
        stored = session.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
        if not stored:
            raise HTTPException(401, AUTH_ERROR)
        if stored.used_at or stored.revoked_at:
            session.execute(
                update(RefreshToken)
                .where(RefreshToken.family_id == stored.family_id, RefreshToken.user_id == stored.user_id)
                .values(revoked_at=now)
            )
            session.commit()
            raise HTTPException(401, AUTH_ERROR)
        expires_at = stored.expires_at.replace(tzinfo=timezone.utc) if stored.expires_at.tzinfo is None else stored.expires_at
        if expires_at <= now:
            stored.revoked_at = now
            session.commit()
            raise HTTPException(401, AUTH_ERROR)
        consumed = session.execute(
            update(RefreshToken)
            .where(
                RefreshToken.token_hash == token_hash,
                RefreshToken.used_at.is_(None),
                RefreshToken.revoked_at.is_(None),
            )
            .values(used_at=now)
        )
        if consumed.rowcount != 1:
            session.execute(
                update(RefreshToken)
                .where(RefreshToken.family_id == stored.family_id, RefreshToken.user_id == stored.user_id)
                .values(revoked_at=now)
            )
            session.commit()
            raise HTTPException(401, AUTH_ERROR)
        user = session.scalar(select(User).where(User.id == stored.user_id))
        if not user:
            stored.revoked_at = now
            session.commit()
            raise HTTPException(401, AUTH_ERROR)
        family_id = stored.family_id
        session.commit()
    return _issue_session(request, response, user, family_id)


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> CurrentUser:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(401, AUTH_ERROR, headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = jwt.decode(
            credentials.credentials,
            JWT_SECRET,
            algorithms=["HS256"],
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
            options={"require_jti": True, "require_sub": True, "require_exp": True},
        )
        jti = claims["jti"]
        expires = int(claims["exp"])
        subject = claims["sub"]
        token_version = int(claims["ver"])
    except (JWTError, KeyError, TypeError, ValueError) as exc:
        raise HTTPException(401, AUTH_ERROR, headers={"WWW-Authenticate": "Bearer"}) from exc
    if _redis_call(redis_client.exists, f"phishguard:revoked:{jti}"):
        raise HTTPException(401, AUTH_ERROR, headers={"WWW-Authenticate": "Bearer"})
    with Session() as session:
        user = session.scalar(select(User).where(User.id == subject))
    if not user or user.token_version != token_version:
        raise HTTPException(401, AUTH_ERROR, headers={"WWW-Authenticate": "Bearer"})
    return CurrentUser(user.id, user.email, user.role, jti, expires)


def require_role(required_role: str):
    levels = {"user": 0, "analyst": 1, "admin": 2}

    def dependency(current: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if current.role not in levels or levels[current.role] < levels[required_role]:
            raise HTTPException(403, "Access denied")
        return current

    return dependency


@router.get("/me")
def me(current: CurrentUser = Depends(get_current_user)):
    return {"id": current.id, "email": current.email, "role": current.role}


@router.post("/password")
def change_password(
    payload: PasswordChangePayload,
    request: Request,
    current: CurrentUser = Depends(get_current_user),
    x_csrf_token: Annotated[str | None, Header()] = None,
):
    _validate_csrf(request, x_csrf_token)
    with Session() as session:
        user = session.scalar(select(User).where(User.id == current.id))
        if not user or not _verify_password(payload.current_password, user.password_hash):
            raise HTTPException(401, AUTH_ERROR)
        user.password_hash = password_hasher.hash(payload.new_password)
        user.token_version += 1
        session.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == current.id)
            .values(revoked_at=datetime.now(timezone.utc))
        )
        session.commit()
        version = user.token_version
    ttl = max(current.token_exp - int(time.time()), 1)
    _redis_call(redis_client.setex, f"phishguard:revoked:{current.token_jti}", ttl, "1")
    return {"ok": True, "token_version": version}


@router.post("/logout")
def logout_session(
    request: Request,
    response: Response,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)] = None,
    x_csrf_token: Annotated[str | None, Header()] = None,
):
    has_csrf_cookie = bool(request.cookies.get("csrf_token"))
    if has_csrf_cookie:
        _validate_csrf(request, x_csrf_token)

    current: CurrentUser | None = None
    if credentials is not None:
        try:
            current = get_current_user(credentials)
        except HTTPException:
            if not has_csrf_cookie:
                raise
    elif not has_csrf_cookie:
        raise HTTPException(401, AUTH_ERROR, headers={"WWW-Authenticate": "Bearer"})

    if current is not None:
        ttl = max(current.token_exp - int(time.time()), 1)
        _redis_call(redis_client.setex, f"phishguard:revoked:{current.token_jti}", ttl, "1")

    raw_token = request.cookies.get("refresh_token")
    if raw_token:
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
        with Session() as session:
            stored = session.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
            if stored and (current is None or stored.user_id == current.id):
                session.execute(
                    update(RefreshToken)
                    .where(RefreshToken.family_id == stored.family_id, RefreshToken.user_id == stored.user_id)
                    .values(revoked_at=datetime.now(timezone.utc))
                )
                session.commit()

    secure = _cookie_secure(request)
    response.delete_cookie("refresh_token", path="/api/v1/auth", secure=secure, httponly=True, samesite="strict")
    response.delete_cookie("csrf_token", path="/", secure=secure, samesite="strict")
    return {"ok": True}

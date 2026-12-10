"""Authentication primitives for the local, single-owner control center."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import HTTPException, Request, status
from sqlmodel import Field, Session, SQLModel, select


SESSION_COOKIE = "aih_session"
SESSION_SECONDS = 8 * 60 * 60
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_MAX_FAILURES = 5
LOGIN_LOCK_SECONDS = 15 * 60


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utcnow().isoformat()


class AuthUser(SQLModel, table=True):
    __tablename__ = "auth_users"
    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(max_length=64, unique=True, index=True)
    password_hash: str
    totp_secret: str
    totp_enabled: bool = False
    created_at: str


class AuthSession(SQLModel, table=True):
    __tablename__ = "auth_sessions"
    id: str = Field(primary_key=True, max_length=32)
    user_id: int = Field(foreign_key="auth_users.id", index=True)
    token_hash: str = Field(unique=True, max_length=64)
    created_at: str
    expires_at: str
    last_seen_at: str
    revoked_at: Optional[str] = None


class RecoveryCode(SQLModel, table=True):
    __tablename__ = "auth_recovery_codes"
    id: str = Field(primary_key=True, max_length=32)
    user_id: int = Field(foreign_key="auth_users.id", index=True)
    code_hash: str = Field(max_length=64)
    used_at: Optional[str] = None


class SecurityEvent(SQLModel, table=True):
    __tablename__ = "auth_security_events"
    id: Optional[int] = Field(default=None, primary_key=True)
    event_type: str = Field(max_length=64, index=True)
    actor_id: Optional[int] = None
    remote_ip: Optional[str] = Field(default=None, max_length=64)
    user_agent: Optional[str] = Field(default=None, max_length=256)
    created_at: str = Field(index=True)


class LoginAttempt(SQLModel, table=True):
    __tablename__ = "auth_login_attempts"
    id: str = Field(primary_key=True, max_length=80)
    failures: int
    window_started_at: float
    locked_until: Optional[float] = None


def _secret(name: str) -> bytes:
    value = os.getenv(name, "")
    if len(value.encode("utf-8")) < 32:
        raise HTTPException(
            status_code=503,
            detail=f"{name} must be configured with at least 32 characters before authentication is available.",
        )
    return value.encode("utf-8")


def hash_password(password: str) -> str:
    try:
        from argon2 import PasswordHasher, Type
    except ImportError as exc:
        raise HTTPException(status_code=503, detail="Install the required Argon2 package.") from exc
    return PasswordHasher(
        time_cost=3, memory_cost=65536, parallelism=1,
        hash_len=32, salt_len=16, type=Type.ID,
    ).hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        from argon2 import PasswordHasher
        from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
    except ImportError as exc:
        raise HTTPException(status_code=503, detail="Install the required Argon2 package.") from exc
    try:
        return PasswordHasher().verify(password_hash, password)
    except (InvalidHashError, VerificationError, VerifyMismatchError):
        return False


def encrypt_totp_secret(secret: str) -> str:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise HTTPException(status_code=503, detail="Install the required cryptography package.") from exc
    key = hashlib.sha256(b"ai-holding/totp-encryption/v1:" + _secret("TOTP_ENCRYPTION_KEY")).digest()
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, secret.encode("ascii"), b"ai-holding-totp-v1")
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_totp_secret(encrypted: str) -> str:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise HTTPException(status_code=503, detail="Install the required cryptography package.") from exc
    key = hashlib.sha256(b"ai-holding/totp-encryption/v1:" + _secret("TOTP_ENCRYPTION_KEY")).digest()
    try:
        payload = base64.urlsafe_b64decode(encrypted.encode("ascii"))
        return AESGCM(key).decrypt(payload[:12], payload[12:], b"ai-holding-totp-v1").decode("ascii")
    except Exception as exc:
        raise HTTPException(status_code=503, detail="TOTP secret cannot be decrypted; check TOTP_ENCRYPTION_KEY.") from exc


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret: str, at: Optional[float] = None) -> str:
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8), casefold=True)
    counter = int((time.time() if at is None else at) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{number:06d}"


def verify_totp(secret: str, code: str, at: Optional[float] = None) -> bool:
    candidate = code.strip()
    if len(candidate) != 6 or not candidate.isascii() or not candidate.isdigit():
        return False
    now = time.time() if at is None else at
    return any(hmac.compare_digest(totp_code(secret, now + step * 30), candidate) for step in (-1, 0, 1))


def provisioning_uri(secret: str, username: str) -> str:
    from urllib.parse import quote
    issuer = "AI Holding"
    label = quote(f"{issuer}:{username}")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
            "&algorithm=SHA1&digits=6&period=30")


def _normalized_recovery(code: str) -> str:
    return "".join(char for char in code.upper() if char.isascii() and char.isalnum())


def _recovery_hash(code: str) -> str:
    return hmac.new(_secret("AUTH_SECRET_KEY"), b"recovery:" + _normalized_recovery(code).encode("ascii"), hashlib.sha256).hexdigest()


def make_recovery_codes() -> list[str]:
    codes = []
    for _ in range(10):
        raw = base64.b32encode(secrets.token_bytes(12)).decode("ascii").rstrip("=")
        codes.append("-".join(raw[i:i + 4] for i in range(0, len(raw), 4)))
    return codes


def store_recovery_codes(db: Session, user_id: int, codes: list[str]) -> None:
    for row in db.exec(select(RecoveryCode).where(RecoveryCode.user_id == user_id)).all():
        db.delete(row)
    for code in codes:
        db.add(RecoveryCode(id=uuid.uuid4().hex, user_id=user_id, code_hash=_recovery_hash(code)))


def consume_recovery_code(db: Session, user_id: int, code: str) -> bool:
    normalized = _normalized_recovery(code)
    if len(normalized) < 16:
        return False
    target = _recovery_hash(normalized)
    for row in db.exec(select(RecoveryCode).where(RecoveryCode.user_id == user_id, RecoveryCode.used_at.is_(None))).all():
        if hmac.compare_digest(row.code_hash, target):
            row.used_at = iso_now()
            db.add(row)
            return True
    return False


def token_digest(token: str) -> str:
    return hmac.new(_secret("AUTH_SECRET_KEY"), b"session:" + token.encode("ascii"), hashlib.sha256).hexdigest()


def log_security_event(db: Session, event_type: str, request: Request, actor_id: Optional[int] = None) -> None:
    remote_ip = request.client.host if request.client else None
    db.add(SecurityEvent(
        event_type=event_type,
        actor_id=actor_id,
        remote_ip=remote_ip[:64] if remote_ip else None,
        user_agent=request.headers.get("user-agent", "")[:256] or None,
        created_at=iso_now(),
    ))


def login_keys(request: Request, username: str) -> tuple[str, str]:
    key = _secret("AUTH_SECRET_KEY")
    remote = request.client.host if request.client else "unknown"
    ip_digest = hmac.new(key, b"ip:" + remote.encode("utf-8", "replace"), hashlib.sha256).hexdigest()
    user_digest = hmac.new(key, b"user:" + username.strip().casefold().encode("utf-8"), hashlib.sha256).hexdigest()
    return f"ip:{ip_digest}", f"user:{user_digest}"


def is_rate_limited(db: Session, keys: tuple[str, ...]) -> bool:
    now = time.time()
    for key in keys:
        row = db.get(LoginAttempt, key)
        if row and row.locked_until and row.locked_until > now:
            return True
    return False


def register_failed_attempt(db: Session, keys: tuple[str, ...], request: Request, actor_id: Optional[int] = None) -> None:
    now = time.time()
    for key in keys:
        row = db.get(LoginAttempt, key)
        if row is None:
            row = LoginAttempt(id=key, failures=0, window_started_at=now)
        elif now - row.window_started_at >= LOGIN_WINDOW_SECONDS:
            row.failures = 0
            row.window_started_at = now
            row.locked_until = None
        row.failures += 1
        if row.failures >= LOGIN_MAX_FAILURES:
            row.locked_until = now + LOGIN_LOCK_SECONDS
        db.add(row)
    log_security_event(db, "auth.login_failed", request, actor_id)
    db.commit()


def clear_attempts(db: Session, keys: tuple[str, ...]) -> None:
    for key in keys:
        row = db.get(LoginAttempt, key)
        if row:
            db.delete(row)


def require_same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if not origin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="A same-origin request is required.")
    from urllib.parse import urlsplit
    parsed = urlsplit(origin)
    if parsed.scheme != request.url.scheme or parsed.netloc != request.url.netloc or parsed.path not in ("", "/"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-origin request rejected.")


def require_loopback(request: Request) -> None:
    import ipaddress
    remote = request.client.host if request.client else ""
    try:
        if not ipaddress.ip_address(remote).is_loopback:
            raise HTTPException(status_code=403, detail="Initial owner setup is available only from this computer.")
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="Initial owner setup is available only from this computer.") from exc


def set_session_cookie(response, token: str) -> None:
    response.set_cookie(
        SESSION_COOKIE, token, max_age=SESSION_SECONDS, httponly=True,
        secure=os.getenv("COOKIE_SECURE", "true").strip().lower() in ("1", "true", "yes"),
        samesite="strict", path="/",
    )


def clear_session_cookie(response) -> None:
    response.delete_cookie(
        SESSION_COOKIE, path="/", httponly=True,
        secure=os.getenv("COOKIE_SECURE", "true").strip().lower() in ("1", "true", "yes"),
        samesite="strict",
    )


def session_expiry() -> str:
    return (utcnow() + timedelta(seconds=SESSION_SECONDS)).isoformat()

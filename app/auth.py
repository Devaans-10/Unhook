"""Authentication, password hashing, signed session cookies, and rate limiting using Python stdlib only."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import threading
import time
from collections import defaultdict, deque
from typing import Callable

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator

from app.config import Settings
from app.database import DuplicateEmailError, UserRecord, create_user, get_user_by_email, get_user_by_id

SESSION_COOKIE_NAME = "fs_session"
SESSION_TTL_SECONDS = 7 * 24 * 60 * 60
PBKDF2_ITERATIONS = 260_000
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def hash_password(password: str) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored PBKDF2 hash in constant time."""
    try:
        parts = stored_hash.split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected_digest = bytes.fromhex(parts[3])
    except (ValueError, TypeError):
        return False

    computed_digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
    )
    return hmac.compare_digest(computed_digest, expected_digest)


def create_session_token(user_id: int, secret_key: str, ttl_seconds: int = SESSION_TTL_SECONDS) -> str:
    """Create an HMAC-SHA256 signed session token containing user ID and expiry."""
    payload = {"uid": int(user_id), "exp": int(time.time()) + ttl_seconds}
    payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
    signature = hmac.new(
        secret_key.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{payload_b64}.{signature}"


def verify_session_token(token: str, secret_key: str) -> int | None:
    """Verify session signature and expiry; return user_id or None."""
    if not token or "." not in token or not secret_key:
        return None
    try:
        payload_b64, sig_hex = token.split(".", 1)
    except ValueError:
        return None

    expected_sig = hmac.new(
        secret_key.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(sig_hex, expected_sig):
        return None

    try:
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        uid = int(payload["uid"])
        exp = int(payload["exp"])
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None

    if exp <= int(time.time()):
        return None
    return uid


def _is_https_request(request: Request) -> bool:
    """Determine if the incoming request arrived over HTTPS (directly or via proxy)."""
    if request.url.scheme.lower() == "https":
        return True
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return forwarded_proto == "https"


def _set_session_cookie(response: Response, request: Request, token: str) -> None:
    """Attach the HttpOnly signed session cookie to the response."""
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        path="/",
        secure=_is_https_request(request),
    )


def _clear_session_cookie(response: Response, request: Request) -> None:
    """Clear the signed session cookie."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
    )


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-IP sliding window rate limiter."""

    def __init__(self, max_attempts: int = 10, window_seconds: float = 60.0) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, client_ip: str) -> bool:
        """Record an attempt for client_ip and return True if allowed, False if limited."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[client_ip]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_attempts:
                return False
            bucket.append(now)
            return True


def _client_ip(request: Request) -> str:
    """Extract client IP address safely."""
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if forwarded:
        return forwarded
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class SignupRequest(BaseModel):
    """Validated signup request payload."""

    name: str = Field(..., min_length=1, max_length=60)
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not (1 <= len(cleaned) <= 60):
            raise ValueError("Name must be between 1 and 60 characters.")
        return cleaned

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not EMAIL_REGEX.match(cleaned):
            raise ValueError("Please enter a valid email address.")
        return cleaned

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        if len(value) < 8 or len(value) > 128:
            raise ValueError("Password must be between 8 and 128 characters.")
        return value


class LoginRequest(BaseModel):
    """Validated login request payload."""

    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not EMAIL_REGEX.match(cleaned):
            raise ValueError("Please enter a valid email address.")
        return cleaned


class UserResponse(BaseModel):
    """Public user profile returned by auth endpoints (never includes password hash)."""

    id: int
    name: str
    email: str


def get_current_user_optional(request: Request, settings: Settings) -> UserRecord | None:
    """Return the authenticated UserRecord from fs_session cookie, or None."""
    token = request.cookies.get(SESSION_COOKIE_NAME, "")
    if not token:
        return None
    user_id = verify_session_token(token, settings.secret_key)
    if user_id is None:
        return None
    return get_user_by_id(settings.database_path, user_id)


def create_auth_router(
    get_settings_fn: Callable[[], Settings],
    login_limiter: SlidingWindowRateLimiter,
    signup_limiter: SlidingWindowRateLimiter,
) -> APIRouter:
    """Build the /api/auth router with isolated limiters and settings lookup."""
    router = APIRouter(prefix="/api/auth", tags=["auth"])

    @router.post("/signup", response_model=UserResponse)
    def signup(payload: SignupRequest, request: Request, response: Response) -> UserResponse:
        if not signup_limiter.check(_client_ip(request)):
            raise HTTPException(
                status_code=429,
                detail="Too many signup attempts. Please wait a minute and try again.",
            )

        settings = get_settings_fn()
        password_hash = hash_password(payload.password)
        try:
            user = create_user(
                settings.database_path,
                email=payload.email,
                name=payload.name,
                password_hash=password_hash,
            )
        except DuplicateEmailError as exc:
            raise HTTPException(
                status_code=409,
                detail="An account with this email already exists. Try logging in instead.",
            ) from exc

        token = create_session_token(user.id, settings.secret_key)
        _set_session_cookie(response, request, token)
        return UserResponse(id=user.id, name=user.name, email=user.email)

    @router.post("/login", response_model=UserResponse)
    def login(payload: LoginRequest, request: Request, response: Response) -> UserResponse:
        if not login_limiter.check(_client_ip(request)):
            raise HTTPException(
                status_code=429,
                detail="Too many login attempts. Please wait a minute and try again.",
            )

        settings = get_settings_fn()
        user = get_user_by_email(settings.database_path, payload.email)
        if user is None or not verify_password(payload.password, user.password_hash):
            raise HTTPException(
                status_code=401,
                detail="Email or password is not right.",
            )

        token = create_session_token(user.id, settings.secret_key)
        _set_session_cookie(response, request, token)
        return UserResponse(id=user.id, name=user.name, email=user.email)

    @router.post("/logout")
    def logout(request: Request, response: Response) -> dict[str, bool]:
        _clear_session_cookie(response, request)
        return {"ok": True}

    @router.get("/me", response_model=UserResponse)
    def me(request: Request) -> UserResponse:
        settings = get_settings_fn()
        user = get_current_user_optional(request, settings)
        if user is None:
            raise HTTPException(status_code=401, detail="Not logged in.")
        return UserResponse(id=user.id, name=user.name, email=user.email)

    return router

"""Tests for Fraud Shield authentication, sessions, rate limiting, and history privacy."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from app.auth import create_session_token
from app.config import Settings
from app.database import init_db
from app.main import create_app


def test_signup_sets_cookie_and_me_returns_user(client: TestClient) -> None:
    res = client.post(
        "/api/auth/signup",
        json={
            "name": "Asha Rao",
            "email": "  Asha@Example.com ",
            "password": "StrongPassword123",
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["name"] == "Asha Rao"
    assert body["email"] == "asha@example.com"
    assert "password" not in body
    assert "password_hash" not in body
    assert "fs_session" in res.cookies

    me_res = client.get("/api/auth/me")
    assert me_res.status_code == 200
    assert me_res.json() == body


def test_duplicate_email_returns_409(client: TestClient) -> None:
    payload = {
        "name": "User One",
        "email": "dup@example.com",
        "password": "Password1234",
    }
    first = client.post("/api/auth/signup", json=payload)
    assert first.status_code == 200

    second = client.post(
        "/api/auth/signup",
        json={"name": "User Two", "email": "DUP@example.com", "password": "OtherPassword99"},
    )
    assert second.status_code == 409


def test_wrong_password_and_unknown_email_return_generic_401(client: TestClient) -> None:
    client.post(
        "/api/auth/signup",
        json={"name": "Ravi", "email": "ravi@example.com", "password": "CorrectPassword1"},
    )
    client.post("/api/auth/logout")

    wrong_pw = client.post(
        "/api/auth/login",
        json={"email": "ravi@example.com", "password": "WrongPassword1"},
    )
    assert wrong_pw.status_code == 401
    assert wrong_pw.json()["detail"] == "Email or password is not right."

    wrong_email = client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "password": "WrongPassword1"},
    )
    assert wrong_email.status_code == 401
    assert wrong_email.json()["detail"] == "Email or password is not right."


def test_password_is_hashed_and_plaintext_absent_from_db(tmp_path: Path) -> None:
    db_file = tmp_path / "auth_hash_check.db"
    settings = Settings(
        gemini_api_key="",
        database_path=str(db_file),
        secret_key="test-secret-key-for-hash-check",
    )
    app = create_app(custom_settings=settings)
    secret_plain = "MySuperSecretPlaintext99!"

    with TestClient(app) as tc:
        res = tc.post(
            "/api/auth/signup",
            json={"name": "Meera", "email": "meera@example.com", "password": secret_plain},
        )
        assert res.status_code == 200

    raw_bytes = db_file.read_bytes()
    assert secret_plain.encode("utf-8") not in raw_bytes

    conn = sqlite3.connect(str(db_file))
    row = conn.execute("SELECT password_hash FROM users WHERE email = ?", ("meera@example.com",)).fetchone()
    conn.close()
    assert row is not None
    assert row[0].startswith("pbkdf2_sha256$260000$")


def test_tampered_or_expired_cookie_is_rejected(tmp_path: Path) -> None:
    db_file = tmp_path / "tamper_check.db"
    settings = Settings(
        gemini_api_key="",
        database_path=str(db_file),
        secret_key="test-secret-key-for-tamper",
    )
    app = create_app(custom_settings=settings)

    with TestClient(app) as tc:
        tc.post(
            "/api/auth/signup",
            json={"name": "Kiran", "email": "kiran@example.com", "password": "ValidPassword1"},
        )
        valid_cookie = tc.cookies.get("fs_session", "")
        assert valid_cookie

        # Tamper signature
        tc.cookies.set("fs_session", valid_cookie[:-4] + "0000")
        assert tc.get("/api/auth/me").status_code == 401

        # Expired token
        expired_token = create_session_token(1, settings.secret_key, ttl_seconds=-10)
        tc.cookies.set("fs_session", expired_token)
        assert tc.get("/api/auth/me").status_code == 401


def test_logout_clears_session(client: TestClient) -> None:
    client.post(
        "/api/auth/signup",
        json={"name": "Dev", "email": "dev@example.com", "password": "ValidPassword1"},
    )
    assert client.get("/api/auth/me").status_code == 200

    out = client.post("/api/auth/logout")
    assert out.status_code == 200
    assert client.get("/api/auth/me").status_code == 401


def test_logged_out_history_is_empty_and_analyzer_still_works(client: TestClient) -> None:
    analyze_res = client.post(
        "/api/analyze",
        json={
            "message": "URGENT: Your bank account will be blocked in 2 hours. Share OTP now.",
            "channel": "sms",
            "audience": "elderly",
        },
    )
    assert analyze_res.status_code == 200
    assert analyze_res.json()["risk_level"] == "high"

    hist_res = client.get("/api/history")
    assert hist_res.status_code == 200
    assert hist_res.json() == []


def test_logged_in_user_sees_only_own_history_and_preview_only(tmp_path: Path) -> None:
    db_file = tmp_path / "isolation_check.db"
    settings = Settings(
        gemini_api_key="",
        database_path=str(db_file),
        secret_key="test-secret-key-for-isolation",
    )
    app = create_app(custom_settings=settings)

    with TestClient(app) as client_a, TestClient(app) as client_b:
        client_a.post(
            "/api/auth/signup",
            json={"name": "Alice", "email": "alice@example.com", "password": "PasswordAlice1"},
        )
        client_b.post(
            "/api/auth/signup",
            json={"name": "Bob", "email": "bob@example.com", "password": "PasswordBob1"},
        )

        long_secret_tail = "SENSITIVE_TAIL_SHOULD_NOT_BE_STORED_IN_DB_12345"
        long_msg = ("URGENT: Click http://bit.ly/test-kyc and share your OTP immediately. " * 4) + long_secret_tail

        res_a = client_a.post(
            "/api/analyze",
            json={"message": long_msg, "channel": "sms", "audience": "general"},
        )
        assert res_a.status_code == 200

        res_b = client_b.post(
            "/api/analyze",
            json={"message": "Reminder: Dental checkup tomorrow at 10 AM.", "channel": "sms", "audience": "general"},
        )
        assert res_b.status_code == 200

        hist_a = client_a.get("/api/history").json()
        hist_b = client_b.get("/api/history").json()

        assert len(hist_a) == 1
        assert len(hist_b) == 1
        assert "bit.ly/test-kyc" in hist_a[0]["message_preview"]
        assert "Dental checkup" in hist_b[0]["message_preview"]
        assert len(hist_a[0]["message_preview"]) <= 200

        # Ensure full input text beyond 200-char preview was not stored in SQLite
        assert long_secret_tail.encode("utf-8") not in db_file.read_bytes()


def test_login_and_signup_rate_limits_return_429(client: TestClient) -> None:
    # 10 signup attempts allowed; 11th returns 429
    for i in range(10):
        res = client.post(
            "/api/auth/signup",
            json={
                "name": f"User {i}",
                "email": f"user{i}@example.com",
                "password": "Password1234",
            },
        )
        assert res.status_code == 200

    blocked_signup = client.post(
        "/api/auth/signup",
        json={"name": "User 10", "email": "user10@example.com", "password": "Password1234"},
    )
    assert blocked_signup.status_code == 429

    # Login rate limit is tracked separately (still gets 10 attempts)
    for _ in range(10):
        res = client.post(
            "/api/auth/login",
            json={"email": "user0@example.com", "password": "WrongPassword!"},
        )
        assert res.status_code == 401

    blocked_login = client.post(
        "/api/auth/login",
        json={"email": "user0@example.com", "password": "WrongPassword!"},
    )
    assert blocked_login.status_code == 429


def test_https_sets_secure_cookie_and_safe_migration_works(tmp_path: Path) -> None:
    db_file = tmp_path / "migrate_check.db"
    # Create legacy analyses table without user_id column
    conn = sqlite3.connect(str(db_file))
    conn.execute(
        """
        CREATE TABLE analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            channel TEXT NOT NULL,
            audience TEXT NOT NULL,
            message_text TEXT NOT NULL,
            message_preview TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            scam_type TEXT NOT NULL,
            verdict_title TEXT NOT NULL,
            verdict_summary TEXT NOT NULL,
            hooks_json TEXT NOT NULL,
            analysis_source TEXT NOT NULL,
            helpful INTEGER NULL,
            user_verdict TEXT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()

    init_db(str(db_file))
    init_db(str(db_file))  # Second call should skip cleanly without error

    settings = Settings(gemini_api_key="", database_path=str(db_file), secret_key="https-secret")
    app = create_app(custom_settings=settings)
    with TestClient(app) as tc:
        res = tc.post(
            "/api/auth/signup",
            json={"name": "HttpsUser", "email": "https@example.com", "password": "Password1234"},
            headers={"x-forwarded-proto": "https"},
        )
        assert res.status_code == 200
        set_cookie_header = res.headers.get("set-cookie", "").lower()
        assert "httponly" in set_cookie_header
        assert "samesite=lax" in set_cookie_header
        assert "secure" in set_cookie_header


def test_serves_auth_page_and_validates_fields_cleanly(client: TestClient) -> None:
    page_res = client.get("/auth.html")
    assert page_res.status_code == 200
    assert "Welcome" in page_res.text

    bad_res = client.post(
        "/api/auth/signup",
        json={"name": "", "email": "not-an-email", "password": "short"},
    )
    assert bad_res.status_code == 422
    body = bad_res.json()
    assert "errors" in body
    assert any(err["field"] == "email" for err in body["errors"])
    assert "short" not in str(body)

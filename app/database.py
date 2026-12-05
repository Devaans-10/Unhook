"""SQLite database management using Python's built-in sqlite3 module."""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator


class DuplicateEmailError(Exception):
    """Raised when attempting to register an email that already exists."""


@dataclass(frozen=True)
class UserRecord:
    """Internal representation of a stored user row."""

    id: int
    email: str
    name: str
    password_hash: str
    created_at: str

from app.schemas import (
    AnalysisSource,
    HistoryItem,
    HookCount,
    HookSignal,
    PracticeScenario,
    RiskLevel,
    StatsResponse,
)

HOOK_DISPLAY_NAMES: dict[str, str] = {
    "urgency": "Urgency & Panic",
    "fake_authority": "Fake Authority",
    "threats": "Threats & Fear",
    "secrecy": "Secrecy & Isolation",
    "payment_demand": "Money or Fee Demand",
    "otp_pin": "OTP, PIN, or Password Request",
    "family_emergency": "Family Emergency Impersonation",
    "suspicious_link": "Suspicious Link or Redirect",
    "too_good_to_be_true": "Unrealistic Reward or Job Hook",
}


SEED_SCENARIOS: list[dict[str, object]] = [
    {
        "title": "Bank KYC Account Freeze SMS",
        "persona": "elderly",
        "channel": "sms",
        "message": (
            "URGENT ALERT: Your SBI bank account will be blocked within 2 hours because "
            "your KYC is expired. Click http://bit.ly/sbi-kyc-update99 immediately and "
            "enter your debit card PIN and OTP to keep your account active."
        ),
        "is_scam": True,
        "expected_hooks": ["urgency", "fake_authority", "threats", "otp_pin", "suspicious_link"],
        "explanation": (
            "Scammers pretend to be your bank and threaten an instant account freeze so you panic "
            "and click a fake link. Real banks never ask for your PIN or OTP via SMS links."
        ),
        "stop_tip": (
            "Do not click the link. Close the message and call the toll-free number printed on the back of your bank card."
        ),
    },
    {
        "title": "Fake 'Digital Arrest' Police Video Call",
        "persona": "elderly",
        "channel": "call",
        "message": (
            "This is Inspector Sharma from Mumbai Cyber Crime Cell. A parcel in your name "
            "with illegal drugs was seized at customs. You are under digital arrest. "
            "Do not tell anyone or hang up, or police will arrest you today. Transfer "
            "Rs. 45,000 security deposit to verify your innocence."
        ),
        "is_scam": True,
        "expected_hooks": ["fake_authority", "threats", "secrecy", "payment_demand", "urgency"],
        "explanation": (
            "There is NO such thing as 'digital arrest' in law. Scammers wear fake uniforms or "
            "use police titles, order you to stay silent ('do not tell anyone'), and demand money."
        ),
        "stop_tip": (
            "Hang up immediately and tell a family member. Real police never ask for money on a call to clear a case."
        ),
    },
    {
        "title": "Grandson / Child Voice-Clone Emergency",
        "persona": "elderly",
        "channel": "whatsapp",
        "message": (
            "Hi Mom, my phone fell in water and broke so I am texting from a friend's number. "
            "I had a minor car accident and need Rs. 18,500 right now for the hospital bill. "
            "Please send via UPI immediately and don't call Dad, he will worry too much."
        ),
        "is_scam": True,
        "expected_hooks": ["family_emergency", "urgency", "payment_demand", "secrecy"],
        "explanation": (
            "This classic 'new number emergency' hook uses love and panic to stop you from checking. "
            "Asking you not to tell another family member ('don't call Dad') isolates you."
        ),
        "stop_tip": (
            "Call your child's REAL saved phone number or call another relative to verify before sending a single rupee."
        ),
    },
    {
        "title": "Remote Internship Registration Fee",
        "persona": "student",
        "channel": "job_offer",
        "message": (
            "Congratulations! You are selected for a Google-partnered remote internship paying "
            "Rs. 45,000/month with no interview needed. Confirm your seat in the next 30 minutes "
            "by paying a refundable Rs. 1,499 training kit fee via UPI."
        ),
        "is_scam": True,
        "expected_hooks": ["too_good_to_be_true", "fake_authority", "urgency", "payment_demand"],
        "explanation": (
            "Real companies never charge candidates a registration, laptop, or training fee to accept an internship or job, "
            "and they never skip interviews while giving a 30-minute deadline."
        ),
        "stop_tip": (
            "Never pay to get a job or internship. Verify openings only on the company's official careers page."
        ),
    },
    {
        "title": "Part-Time Like-and-Earn Task Trap",
        "persona": "job_seeker",
        "channel": "whatsapp",
        "message": (
            "Earn Rs. 3,000 to Rs. 8,000 daily working from home! Just like YouTube videos on Telegram. "
            "To unlock higher VIP tasks and withdraw your bonus, deposit Rs. 2,000 into the merchant wallet now."
        ),
        "is_scam": True,
        "expected_hooks": ["too_good_to_be_true", "payment_demand", "urgency"],
        "explanation": (
            "Task scams pay small amounts at first to build trust, then hook you into depositing your own money "
            "to 'unlock' bigger payouts that never arrive."
        ),
        "stop_tip": (
            "Stop engaging and block the sender. Legitimate employers pay you; you never deposit money to earn wages."
        ),
    },
    {
        "title": "UPI Collect / 'Receive Money' PIN Trick",
        "persona": "first_time",
        "channel": "call",
        "message": (
            "Hello, I am buying your sofa from OLX. I have sent Rs. 10,000 to your Google Pay. "
            "To receive the money into your bank account, open the notification and enter your 4-digit UPI PIN."
        ),
        "is_scam": True,
        "expected_hooks": ["otp_pin", "payment_demand"],
        "explanation": (
            "You NEVER need to enter a UPI PIN or scan a QR code to RECEIVE money. "
            "Entering your PIN authorizes money LEAVING your account!"
        ),
        "stop_tip": (
            "Decline the payment request immediately. Never enter your UPI PIN unless you are paying someone."
        ),
    },
    {
        "title": "Genuine Clinic Appointment Reminder",
        "persona": "general",
        "channel": "sms",
        "message": (
            "Reminder: Your dental checkup with Dr. Nair at City Care Clinic is scheduled for "
            "Tuesday, 10:30 AM. Please bring your previous prescription. Call reception at 080-22334455 to reschedule."
        ),
        "is_scam": False,
        "expected_hooks": [],
        "explanation": (
            "This message has no urgency threats, no suspicious links, no request for OTP/PIN, and no demand for money. "
            "It simply shares appointment details and a standard clinic landline."
        ),
        "stop_tip": (
            "Even with calm messages, always double-check that you actually booked the appointment."
        ),
    },
    {
        "title": "Legitimate Bank Transaction Notification",
        "persona": "first_time",
        "channel": "sms",
        "message": (
            "Your A/c XX4821 is debited for Rs. 450.00 on 05-Dec at Metro Pharmacy via UPI. "
            "If you did not make this transaction, please call 1800-425-3800 or visit your nearest branch."
        ),
        "is_scam": False,
        "expected_hooks": [],
        "explanation": (
            "This is a standard alert: it states what happened, includes NO clickable link, does NOT ask for an OTP or PIN, "
            "and directs you to a branch or official helpline."
        ),
        "stop_tip": (
            "Only if you don't recognize the debit should you open your official bank app directly (not from any SMS link)."
        ),
    },
]


@contextmanager
def get_connection(db_path: str) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection and close it cleanly."""
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str) -> None:
    """Create database tables if missing, migrate columns safely, and seed practice scenarios."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                name TEXT,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NULL,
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
        # Safe migration for existing databases lacking analyses.user_id
        columns = {
            str(row["name"])
            for row in conn.execute("PRAGMA table_info(analyses)").fetchall()
        }
        if "user_id" not in columns:
            conn.execute("ALTER TABLE analyses ADD COLUMN user_id INTEGER NULL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS practice_scenarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL UNIQUE,
                persona TEXT NOT NULL,
                channel TEXT NOT NULL,
                message TEXT NOT NULL,
                is_scam INTEGER NOT NULL,
                expected_hooks_json TEXT NOT NULL,
                explanation TEXT NOT NULL,
                stop_tip TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS practice_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scenario_id INTEGER NOT NULL,
                guessed_is_scam INTEGER NOT NULL,
                correct_verdict INTEGER NOT NULL,
                selected_hooks_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scenario_id) REFERENCES practice_scenarios (id)
            )
            """
        )

        for scenario in SEED_SCENARIOS:
            conn.execute(
                """
                INSERT OR IGNORE INTO practice_scenarios (
                    title, persona, channel, message, is_scam,
                    expected_hooks_json, explanation, stop_tip
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(scenario["title"]),
                    str(scenario["persona"]),
                    str(scenario["channel"]),
                    str(scenario["message"]),
                    1 if scenario["is_scam"] else 0,
                    json.dumps(scenario["expected_hooks"]),
                    str(scenario["explanation"]),
                    str(scenario["stop_tip"]),
                ),
            )


def create_user(
    db_path: str,
    *,
    email: str,
    name: str,
    password_hash: str,
) -> UserRecord:
    """Insert a new user with normalized lowercase email and return the created record."""
    normalized_email = email.strip().lower()
    cleaned_name = name.strip()
    created_at = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        try:
            cursor = conn.execute(
                """
                INSERT INTO users (email, name, password_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (normalized_email, cleaned_name, password_hash, created_at),
            )
        except sqlite3.IntegrityError as exc:
            raise DuplicateEmailError("An account with this email already exists.") from exc
        user_id = int(cursor.lastrowid)
    return UserRecord(
        id=user_id,
        email=normalized_email,
        name=cleaned_name,
        password_hash=password_hash,
        created_at=created_at,
    )


def get_user_by_email(db_path: str, email: str) -> UserRecord | None:
    """Look up a user by normalized email."""
    normalized_email = email.strip().lower()
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, email, name, password_hash, created_at
            FROM users
            WHERE email = ?
            """,
            (normalized_email,),
        ).fetchone()
    if row is None:
        return None
    return UserRecord(
        id=int(row["id"]),
        email=str(row["email"]),
        name=str(row["name"] or ""),
        password_hash=str(row["password_hash"]),
        created_at=str(row["created_at"]),
    )


def get_user_by_id(db_path: str, user_id: int) -> UserRecord | None:
    """Look up a user by primary key."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, email, name, password_hash, created_at
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()
    if row is None:
        return None
    return UserRecord(
        id=int(row["id"]),
        email=str(row["email"]),
        name=str(row["name"] or ""),
        password_hash=str(row["password_hash"]),
        created_at=str(row["created_at"]),
    )


def save_analysis(
    db_path: str,
    *,
    user_id: int | None = None,
    channel: str,
    audience: str,
    message_text: str,
    risk_level: RiskLevel,
    risk_score: int,
    scam_type: str,
    verdict_title: str,
    verdict_summary: str,
    hooks: list[HookSignal],
    analysis_source: AnalysisSource,
) -> tuple[int, str]:
    """Persist an analysis preview (never full text) and return (id, created_at)."""
    created_at = datetime.now(timezone.utc).isoformat()
    clean_preview = " ".join(message_text.split())
    if len(clean_preview) > 200:
        clean_preview = clean_preview[:197] + "..."

    hooks_payload = [
        {"category_id": h.category_id, "category_name": h.category_name, "severity": h.severity}
        for h in hooks
    ]

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO analyses (
                user_id, channel, audience, message_text, message_preview,
                risk_level, risk_score, scam_type, verdict_title,
                verdict_summary, hooks_json, analysis_source, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                channel,
                audience,
                "",
                clean_preview,
                risk_level,
                risk_score,
                scam_type,
                verdict_title,
                verdict_summary,
                json.dumps(hooks_payload),
                analysis_source,
                created_at,
            ),
        )
        return int(cursor.lastrowid), created_at


def update_analysis_feedback(
    db_path: str,
    analysis_id: int,
    helpful: bool,
    user_verdict: str | None,
) -> bool:
    """Update user feedback on an existing analysis. Returns False if not found."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            UPDATE analyses
            SET helpful = ?, user_verdict = ?
            WHERE id = ?
            """,
            (1 if helpful else 0, user_verdict, analysis_id),
        )
        return cursor.rowcount > 0


def list_recent_analyses(
    db_path: str,
    limit: int = 12,
    user_id: int | None = None,
) -> list[HistoryItem]:
    """Return recent message checks for the authenticated user, or empty list if logged out."""
    if user_id is None:
        return []
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, channel, audience, message_preview, risk_level, risk_score,
                   scam_type, hooks_json, analysis_source, helpful, created_at
            FROM analyses
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (user_id, limit),
        ).fetchall()

    items: list[HistoryItem] = []
    for row in rows:
        raw_hooks = json.loads(row["hooks_json"])
        hook_names = [str(item.get("category_name", "")) for item in raw_hooks if item.get("category_name")]
        helpful_val: bool | None = None
        if row["helpful"] is not None:
            helpful_val = bool(row["helpful"])
        items.append(
            HistoryItem(
                id=int(row["id"]),
                channel=str(row["channel"]),
                audience=str(row["audience"]),
                message_preview=str(row["message_preview"]),
                risk_level=row["risk_level"],
                risk_score=int(row["risk_score"]),
                scam_type=str(row["scam_type"]),
                hook_categories=hook_names,
                analysis_source=row["analysis_source"],
                helpful=helpful_val,
                created_at=str(row["created_at"]),
            )
        )
    return items


def list_practice_scenarios(db_path: str, persona: str | None = None) -> list[PracticeScenario]:
    """Return interactive practice scenarios, optionally filtered by persona."""
    with get_connection(db_path) as conn:
        if persona and persona != "all":
            rows = conn.execute(
                """
                SELECT id, title, persona, channel, message, is_scam,
                       expected_hooks_json, explanation, stop_tip
                FROM practice_scenarios
                WHERE persona = ?
                ORDER BY id ASC
                """,
                (persona,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, title, persona, channel, message, is_scam,
                       expected_hooks_json, explanation, stop_tip
                FROM practice_scenarios
                ORDER BY id ASC
                """
            ).fetchall()

    return [
        PracticeScenario(
            id=int(row["id"]),
            title=str(row["title"]),
            persona=row["persona"],
            channel=row["channel"],
            message=str(row["message"]),
            is_scam=bool(row["is_scam"]),
            expected_hooks=list(json.loads(row["expected_hooks_json"])),
            explanation=str(row["explanation"]),
            stop_tip=str(row["stop_tip"]),
        )
        for row in rows
    ]


def get_practice_scenario(db_path: str, scenario_id: int) -> PracticeScenario | None:
    """Fetch a single practice scenario by ID."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, title, persona, channel, message, is_scam,
                   expected_hooks_json, explanation, stop_tip
            FROM practice_scenarios
            WHERE id = ?
            """,
            (scenario_id,),
        ).fetchone()
    if row is None:
        return None
    return PracticeScenario(
        id=int(row["id"]),
        title=str(row["title"]),
        persona=row["persona"],
        channel=row["channel"],
        message=str(row["message"]),
        is_scam=bool(row["is_scam"]),
        expected_hooks=list(json.loads(row["expected_hooks_json"])),
        explanation=str(row["explanation"]),
        stop_tip=str(row["stop_tip"]),
    )


def record_practice_attempt(
    db_path: str,
    scenario_id: int,
    guessed_is_scam: bool,
    correct_verdict: bool,
    selected_hooks: list[str],
) -> tuple[int, int]:
    """Store a practice attempt and return (total_attempts, correct_attempts)."""
    created_at = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO practice_attempts (
                scenario_id, guessed_is_scam, correct_verdict,
                selected_hooks_json, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                scenario_id,
                1 if guessed_is_scam else 0,
                1 if correct_verdict else 0,
                json.dumps(selected_hooks),
                created_at,
            ),
        )
        counts = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(correct_verdict), 0) AS correct
            FROM practice_attempts
            """
        ).fetchone()
    return int(counts["total"]), int(counts["correct"])


def get_stats(db_path: str) -> StatsResponse:
    """Compute aggregate Scam Radar statistics from SQLite."""
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT risk_level, hooks_json FROM analyses").fetchall()
        practice_row = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(correct_verdict), 0) AS correct
            FROM practice_attempts
            """
        ).fetchone()

    total_checks = len(rows)
    high_count = 0
    medium_count = 0
    low_count = 0
    hook_counter: Counter[tuple[str, str]] = Counter()

    for row in rows:
        level = row["risk_level"]
        if level == "high":
            high_count += 1
        elif level == "medium":
            medium_count += 1
        else:
            low_count += 1

        for hook in json.loads(row["hooks_json"]):
            cat_id = str(hook.get("category_id", ""))
            cat_name = str(hook.get("category_name", HOOK_DISPLAY_NAMES.get(cat_id, cat_id)))
            if cat_id:
                hook_counter[(cat_id, cat_name)] += 1

    flagged = high_count + medium_count
    scams_blocked_percent = round((flagged / total_checks) * 100) if total_checks > 0 else 0

    top_hooks = [
        HookCount(category_id=cat_id, category_name=cat_name, count=count)
        for (cat_id, cat_name), count in hook_counter.most_common(6)
    ]

    return StatsResponse(
        total_checks=total_checks,
        high_risk_count=high_count,
        medium_risk_count=medium_count,
        low_risk_count=low_count,
        scams_blocked_percent=scams_blocked_percent,
        practice_total=int(practice_row["total"]),
        practice_correct=int(practice_row["correct"]),
        top_hooks=top_hooks,
    )


def check_db_ready(db_path: str) -> bool:
    """Verify SQLite connection and expected tables exist."""
    try:
        with get_connection(db_path) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM practice_scenarios"
            ).fetchone()
            return row is not None
    except sqlite3.Error:
        return False

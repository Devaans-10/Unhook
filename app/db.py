"""Compatibility alias exporting SQLite database functions."""

from app.database import (  # noqa: F401
    DuplicateEmailError,
    UserRecord,
    check_db_ready,
    create_user,
    get_connection,
    get_practice_scenario,
    get_stats,
    get_user_by_email,
    get_user_by_id,
    init_db,
    list_practice_scenarios,
    list_recent_analyses,
    record_practice_attempt,
    save_analysis,
    update_analysis_feedback,
)

"""FastAPI application entrypoint for Fraud Shield: Spot the Hook."""

from __future__ import annotations

import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.analyzer import analyze_message
from app.auth import (
    SlidingWindowRateLimiter,
    create_auth_router,
    get_current_user_optional,
)
from app.config import Settings, get_settings
from app.database import (
    check_db_ready,
    get_practice_scenario,
    get_stats,
    init_db,
    list_practice_scenarios,
    list_recent_analyses,
    record_practice_attempt,
    update_analysis_feedback,
)
from app.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    FeedbackRequest,
    FeedbackResponse,
    HealthResponse,
    HistoryItem,
    PracticeScenario,
    PracticeSubmitRequest,
    PracticeSubmitResponse,
    StatsResponse,
)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI app instance."""

    # Ensure custom_settings without an explicit secret_key still gets an ephemeral random key.
    resolved_custom_settings = custom_settings
    if resolved_custom_settings is not None and not resolved_custom_settings.secret_key:
        resolved_custom_settings = Settings(
            app_name=resolved_custom_settings.app_name,
            gemini_api_key=resolved_custom_settings.gemini_api_key,
            gemini_model=resolved_custom_settings.gemini_model,
            database_path=resolved_custom_settings.database_path,
            secret_key=secrets.token_hex(32),
            gemini_timeout_seconds=resolved_custom_settings.gemini_timeout_seconds,
            max_message_length=resolved_custom_settings.max_message_length,
        )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        settings = resolved_custom_settings or get_settings()
        application.state.settings = settings
        init_db(settings.database_path)
        yield

    application = FastAPI(
        title="Unhook: Spot the Hook",
        description=(
            "Helps non-tech-savvy users spot the HOOK stage of AI-powered scams "
            "and stop before money or personal data is lost."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    def _settings() -> Settings:
        stored: Settings | None = getattr(application.state, "settings", None)
        return stored or resolved_custom_settings or get_settings()

    login_limiter = SlidingWindowRateLimiter(max_attempts=10, window_seconds=60.0)
    signup_limiter = SlidingWindowRateLimiter(max_attempts=10, window_seconds=60.0)
    application.include_router(create_auth_router(_settings, login_limiter, signup_limiter))

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        errors = []
        for err in exc.errors():
            loc = [str(part) for part in err.get("loc", []) if part != "body"]
            field_name = ".".join(loc) if loc else "input"
            raw_msg = str(err.get("msg", "Invalid value."))
            clean_msg = raw_msg.removeprefix("Value error, ").strip()
            errors.append({"field": field_name, "message": clean_msg})
        summary = errors[0]["message"] if errors else "Please check your input."
        return JSONResponse(
            status_code=422,
            content={"detail": summary, "errors": errors},
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(
        _request: Request,
        _exc: Exception,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"detail": "Something went wrong. Please try again."},
        )

    @application.get("/api/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        settings = _settings()
        return HealthResponse(
            status="ok",
            app_name=settings.app_name,
            gemini_configured=bool(settings.gemini_api_key),
            gemini_model=settings.gemini_model,
            database_ready=check_db_ready(settings.database_path),
        )

    @application.post("/api/analyze", response_model=AnalyzeResponse)
    def analyze(payload: AnalyzeRequest, request: Request) -> AnalyzeResponse:
        settings = _settings()
        if len(payload.message) > settings.max_message_length:
            raise HTTPException(
                status_code=400,
                detail=f"Message must be {settings.max_message_length} characters or fewer.",
            )
        user = get_current_user_optional(request, settings)
        return analyze_message(payload, settings, user_id=user.id if user else None)

    @application.post("/api/analyses/{analysis_id}/feedback", response_model=FeedbackResponse)
    def submit_feedback(analysis_id: int, payload: FeedbackRequest) -> FeedbackResponse:
        settings = _settings()
        updated = update_analysis_feedback(
            settings.database_path,
            analysis_id=analysis_id,
            helpful=payload.helpful,
            user_verdict=payload.user_verdict,
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Analysis record not found.")
        return FeedbackResponse(
            analysis_id=analysis_id,
            helpful=payload.helpful,
            user_verdict=payload.user_verdict,
        )

    @application.get("/api/history", response_model=list[HistoryItem])
    def history(
        request: Request,
        limit: int = Query(default=12, ge=1, le=50),
    ) -> list[HistoryItem]:
        settings = _settings()
        user = get_current_user_optional(request, settings)
        if user is None:
            return []
        return list_recent_analyses(settings.database_path, limit=limit, user_id=user.id)

    @application.get("/api/practice", response_model=list[PracticeScenario])
    def practice_scenarios(persona: str | None = Query(default=None)) -> list[PracticeScenario]:
        settings = _settings()
        return list_practice_scenarios(settings.database_path, persona=persona)

    @application.post("/api/practice/submit", response_model=PracticeSubmitResponse)
    def submit_practice(payload: PracticeSubmitRequest) -> PracticeSubmitResponse:
        settings = _settings()
        scenario = get_practice_scenario(settings.database_path, payload.scenario_id)
        if scenario is None:
            raise HTTPException(status_code=404, detail="Practice scenario not found.")

        correct_verdict = payload.guessed_is_scam == scenario.is_scam
        expected_set = set(scenario.expected_hooks)
        selected_set = set(payload.selected_hooks)
        matched_hooks = sorted(expected_set & selected_set)
        missed_hooks = sorted(expected_set - selected_set)

        total_attempts, correct_attempts = record_practice_attempt(
            settings.database_path,
            scenario_id=scenario.id,
            guessed_is_scam=payload.guessed_is_scam,
            correct_verdict=correct_verdict,
            selected_hooks=payload.selected_hooks,
        )
        accuracy = round((correct_attempts / total_attempts) * 100) if total_attempts > 0 else 0

        return PracticeSubmitResponse(
            scenario_id=scenario.id,
            correct_verdict=correct_verdict,
            is_scam=scenario.is_scam,
            expected_hooks=scenario.expected_hooks,
            matched_hooks=matched_hooks,
            missed_hooks=missed_hooks,
            explanation=scenario.explanation,
            stop_tip=scenario.stop_tip,
            total_attempts=total_attempts,
            correct_attempts=correct_attempts,
            accuracy_percent=accuracy,
        )

    @application.get("/api/stats", response_model=StatsResponse)
    def stats() -> StatsResponse:
        settings = _settings()
        return get_stats(settings.database_path)

    if STATIC_DIR.exists():
        application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @application.get("/", include_in_schema=False)
    def serve_index() -> FileResponse:
        index_path = STATIC_DIR / "index.html"
        if not index_path.exists():
            raise HTTPException(status_code=404, detail="Frontend assets not found.")
        return FileResponse(str(index_path))

    @application.get("/auth.html", include_in_schema=False)
    def serve_auth() -> FileResponse:
        auth_path = STATIC_DIR / "auth.html"
        if not auth_path.exists():
            raise HTTPException(status_code=404, detail="Auth page not found.")
        return FileResponse(str(auth_path))

    return application


app = create_app()

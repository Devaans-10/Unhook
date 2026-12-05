"""Pydantic v2 request and response schemas for Fraud Shield: Spot the Hook."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field, field_validator


RiskLevel = Literal["high", "medium", "low"]
ChannelType = Literal["sms", "whatsapp", "call", "email", "job_offer", "social", "other"]
AudienceType = Literal["general", "elderly", "first_time", "student", "job_seeker"]
AnalysisSource = Literal["gemini_hybrid", "rule_engine"]


class AnalyzeRequest(BaseModel):
    """Payload submitted by the user to check a suspicious message."""

    message: str = Field(..., min_length=3, max_length=4000, description="Suspicious message or call transcript.")
    channel: ChannelType = Field(default="sms", description="Where the message arrived.")
    audience: AudienceType = Field(default="general", description="User profile for tailored advice.")

    @field_validator("message")
    @classmethod
    def strip_and_validate_message(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Please enter at least 3 characters to check.")
        return cleaned


class HookSignal(BaseModel):
    """One detected psychological or technical HOOK tactic."""

    category_id: str
    category_name: str
    severity: Literal["high", "medium", "low"]
    matched_phrases: list[str] = Field(default_factory=list)
    plain_explanation: str
    why_scammers_use_it: str


class HighlightSpan(BaseModel):
    """Character span in the original message representing a detected hook phrase."""

    start: int
    end: int
    phrase: str
    category_id: str
    category_name: str
    severity: Literal["high", "medium", "low"]


class AnalyzeResponse(BaseModel):
    """Complete analysis returned to the frontend."""

    analysis_id: int
    risk_level: RiskLevel
    risk_score: int = Field(..., ge=0, le=100)
    verdict_title: str
    verdict_summary: str
    hook_stage_warning: str
    analysis_source: AnalysisSource
    scam_type: str
    hooks_detected: list[HookSignal] = Field(default_factory=list)
    highlight_spans: list[HighlightSpan] = Field(default_factory=list)
    action_steps: list[str] = Field(default_factory=list)
    safe_reply_script: str
    family_share_text: str
    created_at: str


class FeedbackRequest(BaseModel):
    """User feedback on whether an analysis was helpful or confirmed."""

    helpful: bool
    user_verdict: Literal["scam", "safe", "unsure"] | None = None


class FeedbackResponse(BaseModel):
    """Confirmation of saved feedback."""

    analysis_id: int
    helpful: bool
    user_verdict: str | None = None


class HistoryItem(BaseModel):
    """Summary item for recent message checks."""

    id: int
    channel: str
    audience: str
    message_preview: str
    risk_level: RiskLevel
    risk_score: int
    scam_type: str
    hook_categories: list[str]
    analysis_source: AnalysisSource
    helpful: bool | None = None
    created_at: str


class PracticeScenario(BaseModel):
    """Interactive training scenario for spotting the hook."""

    id: int
    title: str
    persona: AudienceType
    channel: ChannelType
    message: str
    is_scam: bool
    expected_hooks: list[str]
    explanation: str
    stop_tip: str


class PracticeSubmitRequest(BaseModel):
    """User's guess on a practice scenario."""

    scenario_id: int
    guessed_is_scam: bool
    selected_hooks: list[str] = Field(default_factory=list)


class PracticeSubmitResponse(BaseModel):
    """Feedback returned after submitting a practice answer."""

    scenario_id: int
    correct_verdict: bool
    is_scam: bool
    expected_hooks: list[str]
    matched_hooks: list[str]
    missed_hooks: list[str]
    explanation: str
    stop_tip: str
    total_attempts: int
    correct_attempts: int
    accuracy_percent: int


class HookCount(BaseModel):
    """Aggregated count of a hook tactic across analyzed messages."""

    category_id: str
    category_name: str
    count: int


class StatsResponse(BaseModel):
    """Aggregate radar statistics across the app."""

    total_checks: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int
    scams_blocked_percent: int
    practice_total: int
    practice_correct: int
    top_hooks: list[HookCount] = Field(default_factory=list)


class HealthResponse(BaseModel):
    """Service health status."""

    status: str
    app_name: str
    gemini_configured: bool
    gemini_model: str
    database_ready: bool

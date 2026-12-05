"""Hybrid analysis orchestrator combining deterministic hooks and Gemini AI."""

from __future__ import annotations

import re

from app.config import Settings
from app.database import save_analysis
from app.gemini_service import enrich_with_gemini
from app.hook_detector import detect_hooks
from app.schemas import (
    AnalysisSource,
    AnalyzeRequest,
    AnalyzeResponse,
    HighlightSpan,
    HookSignal,
)


def _merge_hooks(base_hooks: list[HookSignal], extra_hooks: list[HookSignal]) -> list[HookSignal]:
    """Merge deterministic hooks with any new hooks discovered by Gemini."""
    merged: dict[str, HookSignal] = {h.category_id: h for h in base_hooks}
    for extra in extra_hooks:
        if extra.category_id not in merged:
            merged[extra.category_id] = extra
        else:
            existing = merged[extra.category_id]
            combined_phrases = list(dict.fromkeys([*existing.matched_phrases, *extra.matched_phrases]))[:5]
            merged[extra.category_id] = existing.model_copy(update={"matched_phrases": combined_phrases})

    severity_rank = {"high": 3, "medium": 2, "low": 1}
    return sorted(
        merged.values(),
        key=lambda h: severity_rank.get(h.severity, 0),
        reverse=True,
    )


def _add_phrase_spans(
    message: str,
    existing_spans: list[HighlightSpan],
    hooks: list[HookSignal],
) -> list[HighlightSpan]:
    """Locate spans for any additional phrases surfaced by Gemini."""
    spans = list(existing_spans)
    for hook in hooks:
        for phrase in hook.matched_phrases:
            if len(phrase) < 3:
                continue
            for match in re.finditer(re.escape(phrase), message, flags=re.IGNORECASE):
                start, end = match.start(), match.end()
                overlaps = any(not (end <= s.start or start >= s.end) for s in spans)
                if not overlaps:
                    spans.append(
                        HighlightSpan(
                            start=start,
                            end=end,
                            phrase=message[start:end],
                            category_id=hook.category_id,
                            category_name=hook.category_name,
                            severity=hook.severity,
                        )
                    )
    spans.sort(key=lambda s: s.start)
    return spans


def _build_family_share_text(
    *,
    channel: str,
    verdict_title: str,
    scam_type: str,
    hooks: list[HookSignal],
) -> str:
    """Create a plain-English summary the user can send to a family member."""
    hook_names = ", ".join(h.category_name for h in hooks[:3]) if hooks else "None detected"
    return (
        f"Unhook Check ({channel.upper()}): {verdict_title}\n"
        f"Pattern: {scam_type}\n"
        f"Hooks spotted: {hook_names}\n"
        f"I paused before clicking, paying, or sharing any code. Can you help me double-check this?"
    )


def analyze_message(
    payload: AnalyzeRequest,
    settings: Settings,
    *,
    user_id: int | None = None,
) -> AnalyzeResponse:
    """Analyze a suspicious message, persist the result, and return guidance."""
    rule_result = detect_hooks(payload.message, audience=payload.audience)
    rule_summary = ", ".join(h.category_name for h in rule_result.hooks_detected) or "None"

    gemini_result = enrich_with_gemini(
        message=payload.message,
        channel=payload.channel,
        audience=payload.audience,
        rule_summary=rule_summary,
        settings=settings,
    )

    if gemini_result is not None:
        analysis_source: AnalysisSource = "gemini_hybrid"
        merged_hooks = _merge_hooks(rule_result.hooks_detected, gemini_result.extra_hooks)
        highlight_spans = _add_phrase_spans(payload.message, rule_result.highlight_spans, merged_hooks)

        # Safety guardrail: never let LLM downgrade a strong deterministic high-risk detection to low.
        risk_score = max(rule_result.risk_score, gemini_result.risk_score)
        risk_order = {"low": 1, "medium": 2, "high": 3}
        risk_level = (
            rule_result.risk_level
            if risk_order[rule_result.risk_level] > risk_order[gemini_result.risk_level]
            else gemini_result.risk_level
        )

        scam_type = gemini_result.scam_type or rule_result.scam_type
        verdict_title = gemini_result.verdict_title
        verdict_summary = gemini_result.verdict_summary
        hook_stage_warning = gemini_result.hook_stage_warning
        action_steps = gemini_result.action_steps
        safe_reply_script = gemini_result.safe_reply_script
    else:
        analysis_source = "rule_engine"
        merged_hooks = rule_result.hooks_detected
        highlight_spans = rule_result.highlight_spans
        risk_score = rule_result.risk_score
        risk_level = rule_result.risk_level
        scam_type = rule_result.scam_type
        verdict_title = rule_result.verdict_title
        verdict_summary = rule_result.verdict_summary
        hook_stage_warning = rule_result.hook_stage_warning
        action_steps = rule_result.action_steps
        safe_reply_script = rule_result.safe_reply_script

    analysis_id, created_at = save_analysis(
        settings.database_path,
        user_id=user_id,
        channel=payload.channel,
        audience=payload.audience,
        message_text=payload.message,
        risk_level=risk_level,
        risk_score=risk_score,
        scam_type=scam_type,
        verdict_title=verdict_title,
        verdict_summary=verdict_summary,
        hooks=merged_hooks,
        analysis_source=analysis_source,
    )

    family_share_text = _build_family_share_text(
        channel=payload.channel,
        verdict_title=verdict_title,
        scam_type=scam_type,
        hooks=merged_hooks,
    )

    return AnalyzeResponse(
        analysis_id=analysis_id,
        risk_level=risk_level,
        risk_score=risk_score,
        verdict_title=verdict_title,
        verdict_summary=verdict_summary,
        hook_stage_warning=hook_stage_warning,
        analysis_source=analysis_source,
        scam_type=scam_type,
        hooks_detected=merged_hooks,
        highlight_spans=highlight_spans,
        action_steps=action_steps,
        safe_reply_script=safe_reply_script,
        family_share_text=family_share_text,
        created_at=created_at,
    )

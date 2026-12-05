"""Optional Google Gemini enrichment using the official google-genai SDK.

If GEMINI_API_KEY is missing or any API/parsing error occurs, returns None so
the application continues working seamlessly via the deterministic rule engine.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass

from google import genai
from google.genai import types

from app.config import Settings
from app.schemas import AudienceType, ChannelType, HookSignal, RiskLevel

logger = logging.getLogger(__name__)


@dataclass
class GeminiEnrichment:
    """Structured plain-English insights returned by Gemini."""

    risk_level: RiskLevel
    risk_score: int
    scam_type: str
    verdict_title: str
    verdict_summary: str
    hook_stage_warning: str
    extra_hooks: list[HookSignal]
    action_steps: list[str]
    safe_reply_script: str


_SYSTEM_INSTRUCTION = """You are Unhook, a calm, reassuring protector helping non-tech-savvy people
(elderly parents, first-time smartphone users, students, and job seekers) spot the HOOK stage of a scam.

Analyze the user's message and identify psychological or technical hooks:
- urgency (artificial deadlines, act now)
- fake_authority (impersonating police, bank, RBI, customs, HR, tech support)
- threats (account freeze, arrest, legal trouble, fine)
- secrecy (don't tell family, stay on the call)
- payment_demand (fees, UPI transfer, gift cards, deposits)
- otp_pin (OTP, PIN, CVV, password, screen-sharing)
- family_emergency (relative in sudden trouble from a new number)
- suspicious_link (shortened URLs or lookalike links)
- too_good_to_be_true (no-interview high-pay job, task scam, lottery prize)

Write all text in clear, warm, everyday English at an easy reading level. Never use technical jargon.
Return ONLY valid JSON matching this schema:
{
  "risk_level": "high" | "medium" | "low",
  "risk_score": integer 0-100,
  "scam_type": "short plain-English label",
  "verdict_title": "short headline starting with STOP, PAUSE, or LOOKS SAFE",
  "verdict_summary": "2 calm sentences explaining what is happening",
  "hook_stage_warning": "1-2 sentences explaining the hook tactic being used",
  "additional_hooks": [
    {
      "category_id": one of the 9 ids above,
      "category_name": "human readable name",
      "severity": "high" | "medium" | "low",
      "matched_phrases": ["exact short quote from message"],
      "plain_explanation": "1 simple sentence",
      "why_scammers_use_it": "1 simple sentence"
    }
  ],
  "action_steps": ["3 or 4 short concrete steps"],
  "safe_reply_script": "1 short sentence the user can reply or say before hanging up"
}"""


def enrich_with_gemini(
    *,
    message: str,
    channel: ChannelType,
    audience: AudienceType,
    rule_summary: str,
    settings: Settings,
) -> GeminiEnrichment | None:
    """Call Gemini if configured; return None gracefully on missing key or failure."""
    if not settings.gemini_api_key:
        return None

    prompt = (
        f"Channel: {channel}\n"
        f"Reader profile: {audience}\n"
        f"Preliminary rule signals: {rule_summary}\n\n"
        f"Message to check:\n\"\"\"\n{message}\n\"\"\""
    )

    try:
        client = genai.Client(api_key=settings.gemini_api_key)
        response = client.models.generate_content(
            model=settings.gemini_model,
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=_SYSTEM_INSTRUCTION,
                temperature=0.2,
                response_mime_type="application/json",
            ),
        )
        raw_text = (response.text or "").strip()
        if not raw_text:
            return None

        data = json.loads(raw_text)
        risk_level = data.get("risk_level", "medium")
        if risk_level not in ("high", "medium", "low"):
            risk_level = "medium"

        risk_score = int(data.get("risk_score", 50))
        risk_score = max(0, min(100, risk_score))

        extra_hooks: list[HookSignal] = []
        valid_ids = {
            "urgency",
            "fake_authority",
            "threats",
            "secrecy",
            "payment_demand",
            "otp_pin",
            "family_emergency",
            "suspicious_link",
            "too_good_to_be_true",
        }
        for item in data.get("additional_hooks", []):
            if not isinstance(item, dict):
                continue
            cat_id = str(item.get("category_id", "")).strip()
            if cat_id not in valid_ids:
                continue
            sev = str(item.get("severity", "medium"))
            if sev not in ("high", "medium", "low"):
                sev = "medium"
            phrases = [str(p) for p in item.get("matched_phrases", []) if isinstance(p, str) and p.strip()][:4]
            extra_hooks.append(
                HookSignal(
                    category_id=cat_id,
                    category_name=str(item.get("category_name", cat_id)).strip() or cat_id,
                    severity=sev,  # type: ignore[arg-type]
                    matched_phrases=phrases,
                    plain_explanation=str(item.get("plain_explanation", "")).strip() or "Suspicious persuasion tactic detected.",
                    why_scammers_use_it=str(item.get("why_scammers_use_it", "")).strip() or "Scammers use this to rush or pressure your decision.",
                )
            )

        action_steps = [
            str(s).strip()
            for s in data.get("action_steps", [])
            if isinstance(s, str) and s.strip()
        ][:4]

        if not action_steps or not data.get("verdict_title") or not data.get("verdict_summary"):
            return None

        return GeminiEnrichment(
            risk_level=risk_level,  # type: ignore[arg-type]
            risk_score=risk_score,
            scam_type=str(data.get("scam_type", "Suspicious Message")).strip(),
            verdict_title=str(data.get("verdict_title", "")).strip(),
            verdict_summary=str(data.get("verdict_summary", "")).strip(),
            hook_stage_warning=str(data.get("hook_stage_warning", "")).strip()
            or "Pause before acting—scammers rely on rushing your decision.",
            extra_hooks=extra_hooks,
            action_steps=action_steps,
            safe_reply_script=str(data.get("safe_reply_script", "")).strip()
            or "I will verify this independently through official channels before responding.",
        )
    except Exception as exc:
        logger.warning("Gemini enrichment failed; falling back to rule engine: %s", exc)
        return None

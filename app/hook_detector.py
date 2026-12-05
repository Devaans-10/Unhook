"""Deterministic rule-based HOOK stage detector for Fraud Shield."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.schemas import AudienceType, HighlightSpan, HookSignal, RiskLevel


@dataclass(frozen=True)
class HookRule:
    """Definition of a scam hook category and its detection patterns."""

    category_id: str
    category_name: str
    severity: str  # "high" | "medium" | "low"
    weight: int
    patterns: tuple[str, ...]
    plain_explanation: str
    why_scammers_use_it: str


HOOK_RULES: tuple[HookRule, ...] = (
    HookRule(
        category_id="otp_pin",
        category_name="OTP, PIN, or Password Request",
        severity="high",
        weight=38,
        patterns=(
            r"\b(?:otp|one[- ]time password|verification code)\b",
            r"\b(?:upi pin|atm pin|debit card pin|card pin|enter (?:your )?pin|share (?:your )?pin)\b",
            r"\b(?:cvv|card number|password|passcode|netbanking password)\b",
            r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|screen ?share|share your screen)\b",
        ),
        plain_explanation="The message asks for a secret code (OTP, PIN, CVV, password) or screen-sharing access.",
        why_scammers_use_it="With your OTP, PIN, or screen access, a scammer can empty your bank account in seconds. You never need a PIN to receive money.",
    ),
    HookRule(
        category_id="payment_demand",
        category_name="Money or Fee Demand",
        severity="high",
        weight=32,
        patterns=(
            r"\b(?:registration|processing|training|verification|joining|customs|clearance|security)\s+(?:fee|deposit|charge|charges)\b",
            r"\b(?:pay|send|transfer|deposit)\s+(?:rs\.?|inr|\$|usd|rupees|money|amount)\b",
            r"\b(?:pay|send|transfer|deposit)\s+now\b",
            r"\b(?:send via upi|pay via upi|merchant wallet|gift card|google play card|itunes card|crypto(?:currency)?|bitcoin)\b",
            r"\b(?:scan (?:the |this )?qr|to receive (?:the )?money|unlock (?:your )?(?:bonus|withdrawal|reward|tasks))\b",
            r"\b(?:refundable fee|refundable deposit)\b",
        ),
        plain_explanation="The message pushes you to send money, pay a fee, buy gift cards, or scan a QR code.",
        why_scammers_use_it="Once money is sent via UPI, gift card, or bank transfer, it is very hard to get back. Real jobs, prizes, and police never ask for fees.",
    ),
    HookRule(
        category_id="threats",
        category_name="Threats & Fear",
        severity="high",
        weight=28,
        patterns=(
            r"\b(?:account (?:will be |has been )?(?:blocked|suspended|frozen|closed|deactivated))\b",
            r"\b(?:sim (?:will be )?(?:blocked|deactivated)|kyc (?:is )?(?:expired|suspended))\b",
            r"\b(?:digital arrest|under arrest|arrest warrant|non[- ]bailable|legal action|court notice|fir registered)\b",
            r"\b(?:seized|illegal drugs|money laundering|penalty|heavy fine|police will arrest)\b",
        ),
        plain_explanation="It threatens terrible consequences like account suspension, arrest, or legal trouble.",
        why_scammers_use_it="Fear shuts down logical thinking. Scammers scare you so you obey quickly instead of pausing to verify.",
    ),
    HookRule(
        category_id="secrecy",
        category_name="Secrecy & Isolation",
        severity="high",
        weight=28,
        patterns=(
            r"\b(?:do not tell|don't tell|never tell|tell anyone|tell nobody)\b",
            r"\b(?:do not call|don't call|do not inform|don't inform|keep (?:this |it )?(?:secret|confidential|private))\b",
            r"\b(?:do not hang up|don't hang up|stay on (?:the )?(?:call|line)|don't disconnect)\b",
            r"\b(?:don't tell (?:dad|mom|anyone|your family|your parents))\b",
        ),
        plain_explanation="It tells you to keep secrets, stay on the call, or avoid talking to family.",
        why_scammers_use_it="A trusted friend or family member would immediately spot the scam, so scammers try to isolate you.",
    ),
    HookRule(
        category_id="family_emergency",
        category_name="Family Emergency Impersonation",
        severity="high",
        weight=30,
        patterns=(
            r"\b(?:phone (?:fell|broke|is broken|lost|stolen)|texting from (?:a )?friend'?s number|my new number)\b",
            r"\b(?:car accident|minor accident|in the hospital|hospital bill|medical emergency|stuck at (?:the )?airport|need bail)\b",
            r"\b(?:hi mom|hi dad|hello mom|hello dad|grandma|grandpa)\b(?=.{0,80}\b(?:need money|send|upi|rs\.?|emergency|accident)\b)",
        ),
        plain_explanation="Someone claims to be a loved one in sudden trouble texting from an unknown number.",
        why_scammers_use_it="Scammers exploit love and panic—sometimes even using AI voice clones—so you send money before calling your relative's real number.",
    ),
    HookRule(
        category_id="fake_authority",
        category_name="Fake Authority",
        severity="medium",
        weight=20,
        patterns=(
            r"\b(?:cyber ?crime cell|crime branch|cbi|ed officer|rbi|sebi|income tax department|customs officer|narcotics)\b",
            r"\b(?:inspector|sub[- ]inspector|officer|magistrate|bank manager|kyc department|fraud department)\b",
            r"\b(?:microsoft support|apple support|google support|amazon support|hr department)\b",
            r"\b(?:sbi bank|hdfc support|icici support|paytm kyc|phonepe support)\b",
        ),
        plain_explanation="The sender drops official titles like Police, Customs, RBI, Bank Manager, or Tech Support.",
        why_scammers_use_it="People naturally respect and fear authority figures. Scammers borrow official names to make fake demands feel mandatory.",
    ),
    HookRule(
        category_id="urgency",
        category_name="Urgency & Panic",
        severity="medium",
        weight=18,
        patterns=(
            r"\b(?:urgent(?:ly)?|urgent alert|act now|right now|immediately|at once)\b",
            r"\b(?:within \d+ (?:minute|minutes|hour|hours)|next \d+ (?:minute|minutes|hour|hours))\b",
            r"\b(?:final notice|last warning|last chance|before midnight|expires? today|today only)\b",
        ),
        plain_explanation="It creates an artificial countdown or emergency demanding instant action.",
        why_scammers_use_it="Scammers rush you so you don't take five minutes to check with family or look up the official number.",
    ),
    HookRule(
        category_id="suspicious_link",
        category_name="Suspicious Link or Redirect",
        severity="high",
        weight=24,
        patterns=(
            r"https?://(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|t\.co|shorturl\.at|is\.gd|ngrok\S*)/\S+",
            r"https?://\d{1,3}(?:\.\d{1,3}){3}\S*",
            r"https?://[^\s]*(?:kyc|verify|update|claim|reward|login|refund|sbi|hdfc|icici)[^\s]*",
            r"\b(?:click (?:this |the )?link|tap (?:this |the )?link|open this link)\b",
        ),
        plain_explanation="It includes a shortened or lookalike web link designed to capture your details.",
        why_scammers_use_it="Shortened or fake lookalike URLs hide the real destination and lead to lookalike bank or payment pages.",
    ),
    HookRule(
        category_id="too_good_to_be_true",
        category_name="Unrealistic Reward or Job Hook",
        severity="medium",
        weight=22,
        patterns=(
            r"\b(?:no interview needed|without interview|100% guaranteed job|guaranteed selection)\b",
            r"\b(?:earn rs\.?\s*\d[\d,]*\s*(?:to|-)\s*(?:rs\.?\s*)?\d[\d,]*\s*daily|earn daily|work from home.{0,30}daily)\b",
            r"\b(?:like youtube videos|rate hotels|telegram task|vip tasks)\b",
            r"\b(?:you (?:have )?won|congratulations[!,. ]+you (?:are|were) selected|lottery winner|claim your prize)\b",
        ),
        plain_explanation="It promises easy money, instant job offers with no interview, or surprise prizes.",
        why_scammers_use_it="Excitement lowers your guard just like fear does—especially for students and job seekers looking for income.",
    ),
)


@dataclass
class RuleAnalysisResult:
    """Intermediate output from the deterministic hook engine."""

    risk_level: RiskLevel
    risk_score: int
    scam_type: str
    verdict_title: str
    verdict_summary: str
    hook_stage_warning: str
    hooks_detected: list[HookSignal]
    highlight_spans: list[HighlightSpan]
    action_steps: list[str]
    safe_reply_script: str


def _infer_scam_type(hook_ids: set[str], text_lower: str) -> str:
    """Identify the likely scam pattern in plain language."""
    if "family_emergency" in hook_ids:
        return "Family Emergency / Impersonation Scam"
    if "digital arrest" in text_lower or ("fake_authority" in hook_ids and "threats" in hook_ids and "secrecy" in hook_ids):
        return "Fake Police / 'Digital Arrest' Extortion"
    if "too_good_to_be_true" in hook_ids and ("job" in text_lower or "internship" in text_lower or "task" in text_lower or "youtube" in text_lower):
        return "Fake Job / Internship / Task Scam"
    if "otp_pin" in hook_ids and ("kyc" in text_lower or "bank" in text_lower or "account" in text_lower):
        return "Bank KYC / Account Takeover Phishing"
    if "otp_pin" in hook_ids and ("upi" in text_lower or "receive" in text_lower or "qr" in text_lower):
        return "UPI Collect / PIN Theft Scam"
    if "suspicious_link" in hook_ids and ("fake_authority" in hook_ids or "threats" in hook_ids):
        return "Phishing Link Impersonation"
    if "payment_demand" in hook_ids:
        return "Advance-Fee / Payment Demand Scam"
    if hook_ids:
        return "Suspicious Persuasion Attempt"
    return "No Known Scam Hook Detected"


def _build_audience_actions(
    risk_level: RiskLevel,
    hooks: list[HookSignal],
    audience: AudienceType,
) -> tuple[list[str], str]:
    """Generate simple, calm, actionable steps and a safe reply script."""
    hook_ids = {h.category_id for h in hooks}

    if risk_level == "low":
        steps = [
            "No common scam hooks were spotted, but still pause before clicking anything unexpected.",
            "If the message mentions an account or appointment, verify inside the official app or saved number you already trust.",
            "Never share an OTP, UPI PIN, or password—even if a message seems polite.",
        ]
        script = "No reply needed. If you want to double-check, contact the organization using a number from their official website."
        return steps, script

    steps: list[str] = []
    if "otp_pin" in hook_ids:
        steps.append("STOP immediately: Never share an OTP, PIN, CVV, or screen-sharing code. You never need a PIN to receive money.")
    if "suspicious_link" in hook_ids:
        steps.append("Do NOT tap the link. If it mentions your bank or service, open your official app directly or type the real website yourself.")
    if "family_emergency" in hook_ids:
        steps.append("Call your family member on their REAL saved phone number (not the new number) or check with another relative first.")
    if "fake_authority" in hook_ids or "threats" in hook_ids:
        steps.append("Take a deep breath: Real police, courts, and banks never demand money on a phone call or hold anyone under 'digital arrest'.")
    if "payment_demand" in hook_ids or "too_good_to_be_true" in hook_ids:
        steps.append("Never pay a 'registration', 'training', or 'clearance' fee to get a job, prize, or refund.")

    if audience == "elderly":
        steps.append("Show this message to a trusted family member or call them before taking any step.")
    elif audience == "student" or audience == "job_seeker":
        steps.append("Verify any job or internship on the company's official careers page—never through Telegram or WhatsApp fees.")
    elif audience == "first_time":
        steps.append("Close the chat or hang up. Block the sender if they keep messaging you.")
    else:
        steps.append("Verify independently through an official helpline or ask someone you trust before responding.")

    # Keep the checklist focused and scannable (max 4 steps)
    steps = steps[:4]

    if "family_emergency" in hook_ids:
        script = "I am going to call your regular phone number right now to verify before sending anything."
    elif "fake_authority" in hook_ids or "threats" in hook_ids:
        script = "I do not share details or pay over calls/messages. I will verify directly at my local station or official branch."
    elif "too_good_to_be_true" in hook_ids:
        script = "I do not pay fees for jobs, tasks, or prizes. Please remove me from your list."
    else:
        script = "I never share OTPs, PINs, or click verification links. I will check directly with my official provider."

    return steps, script


def detect_hooks(message: str, audience: AudienceType = "general") -> RuleAnalysisResult:
    """Analyze a message for HOOK tactics and return spans, risk score, and guidance."""
    raw_spans: list[HighlightSpan] = []
    hooks_detected: list[HookSignal] = []
    score = 0

    for rule in HOOK_RULES:
        matched_phrases: list[str] = []
        seen_lower: set[str] = set()

        for pattern in rule.patterns:
            for match in re.finditer(pattern, message, flags=re.IGNORECASE):
                phrase = match.group(0).strip()
                if not phrase:
                    continue
                phrase_lower = phrase.lower()
                if phrase_lower not in seen_lower:
                    seen_lower.add(phrase_lower)
                    matched_phrases.append(phrase)
                raw_spans.append(
                    HighlightSpan(
                        start=match.start(),
                        end=match.end(),
                        phrase=message[match.start() : match.end()],
                        category_id=rule.category_id,
                        category_name=rule.category_name,
                        severity=rule.severity,  # type: ignore[arg-type]
                    )
                )

        if matched_phrases:
            # First match adds full rule weight; extra distinct phrases add small reinforcement.
            bonus = min(8, (len(matched_phrases) - 1) * 4)
            score += rule.weight + bonus
            hooks_detected.append(
                HookSignal(
                    category_id=rule.category_id,
                    category_name=rule.category_name,
                    severity=rule.severity,  # type: ignore[arg-type]
                    matched_phrases=matched_phrases[:5],
                    plain_explanation=rule.plain_explanation,
                    why_scammers_use_it=rule.why_scammers_use_it,
                )
            )

    # Multi-hook combo boost: scammers rarely use just one psychological hook.
    if len(hooks_detected) >= 3:
        score += 12
    elif len(hooks_detected) == 2:
        score += 6

    risk_score = max(5, min(99, score)) if hooks_detected else 8

    # Deduplicate overlapping highlight spans, keeping longer / higher-severity spans.
    severity_rank = {"high": 3, "medium": 2, "low": 1}
    sorted_spans = sorted(
        raw_spans,
        key=lambda s: (s.start, -severity_rank.get(s.severity, 0), -(s.end - s.start)),
    )
    non_overlapping: list[HighlightSpan] = []
    for span in sorted_spans:
        if non_overlapping and span.start < non_overlapping[-1].end:
            prev = non_overlapping[-1]
            # Replace if current span covers strictly more with equal/higher severity
            if (
                severity_rank.get(span.severity, 0) > severity_rank.get(prev.severity, 0)
                or (
                    severity_rank.get(span.severity, 0) == severity_rank.get(prev.severity, 0)
                    and (span.end - span.start) > (prev.end - prev.start)
                )
            ):
                non_overlapping[-1] = span
            continue
        non_overlapping.append(span)

    hook_ids = {h.category_id for h in hooks_detected}
    high_severity_hits = sum(1 for h in hooks_detected if h.severity == "high")

    if risk_score >= 55 or high_severity_hits >= 2 or ("otp_pin" in hook_ids and len(hooks_detected) >= 1 and risk_score >= 38):
        risk_level: RiskLevel = "high"
        verdict_title = "STOP — Strong Scam Hook Detected"
        verdict_summary = (
            "This message uses high-pressure scam tactics designed to make you panic or act before thinking. "
            "Do not send money, click links, or share any codes."
        )
        hook_stage_warning = (
            "You are in the HOOK stage: the sender is trying to trigger fear, urgency, or excitement right now. "
            "Pausing breaks their control."
        )
    elif risk_score >= 22 or len(hooks_detected) >= 1:
        risk_level = "medium"
        verdict_title = "PAUSE — Suspicious Hook Signals Found"
        verdict_summary = (
            "Some words in this message match common scam hooks. Slow down and verify through an official source "
            "or a trusted family member before responding."
        )
        hook_stage_warning = (
            "Possible HOOK stage: even one pressure tactic or unusual request is a reason to stop and verify."
        )
    else:
        risk_level = "low"
        verdict_title = "LOOKS SAFE — No Clear Scam Hooks Found"
        verdict_summary = (
            "We did not spot classic scam hooks like threats, urgency, secrecy, or OTP/payment demands. "
            "Still, stay alert if you were not expecting this message."
        )
        hook_stage_warning = (
            "No obvious hook detected. Always trust your instincts—if something feels off, verify directly."
        )

    scam_type = _infer_scam_type(hook_ids, message.lower())
    action_steps, safe_reply_script = _build_audience_actions(risk_level, hooks_detected, audience)

    # Sort hooks so high-severity hooks appear first.
    hooks_detected.sort(key=lambda h: severity_rank.get(h.severity, 0), reverse=True)

    return RuleAnalysisResult(
        risk_level=risk_level,
        risk_score=risk_score,
        scam_type=scam_type,
        verdict_title=verdict_title,
        verdict_summary=verdict_summary,
        hook_stage_warning=hook_stage_warning,
        hooks_detected=hooks_detected,
        highlight_spans=non_overlapping,
        action_steps=action_steps,
        safe_reply_script=safe_reply_script,
    )

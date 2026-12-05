"""Unit tests for the deterministic HOOK stage detector."""

from __future__ import annotations

from app.hook_detector import detect_hooks


def test_detects_bank_kyc_scam_hooks() -> None:
    msg = (
        "URGENT ALERT: Your SBI bank account will be blocked within 2 hours because your KYC is expired. "
        "Click http://bit.ly/sbi-kyc-update99 immediately and enter your debit card PIN and OTP."
    )
    result = detect_hooks(msg, audience="elderly")
    found_ids = {h.category_id for h in result.hooks_detected}

    assert result.risk_level == "high"
    assert result.risk_score >= 70
    assert {"urgency", "threats", "otp_pin", "suspicious_link"}.issubset(found_ids)
    assert len(result.highlight_spans) >= 4
    # Verify spans map cleanly back to the exact substrings without overlapping
    for idx, span in enumerate(result.highlight_spans):
        assert msg[span.start : span.end] == span.phrase
        if idx > 0:
            assert span.start >= result.highlight_spans[idx - 1].end


def test_detects_digital_arrest_scam_with_secrecy_and_authority() -> None:
    msg = (
        "This is Inspector Sharma from Mumbai Cyber Crime Cell. You are under digital arrest. "
        "Do not tell anyone or hang up. Transfer Rs. 45,000 security deposit today."
    )
    result = detect_hooks(msg, audience="elderly")
    found_ids = {h.category_id for h in result.hooks_detected}

    assert result.risk_level == "high"
    assert {"fake_authority", "threats", "secrecy", "payment_demand"}.issubset(found_ids)
    assert "Digital Arrest" in result.scam_type


def test_detects_family_emergency_impersonation() -> None:
    msg = (
        "Hi Mom, my phone fell in water and broke so I am texting from a friend's number. "
        "I had a car accident and need Rs. 18,500 right now for the hospital bill. Don't call Dad."
    )
    result = detect_hooks(msg, audience="elderly")
    found_ids = {h.category_id for h in result.hooks_detected}

    assert result.risk_level == "high"
    assert {"family_emergency", "urgency", "secrecy"}.issubset(found_ids)


def test_detects_job_internship_fee_scam() -> None:
    msg = (
        "Congratulations! You are selected for a remote internship with no interview needed. "
        "Pay a refundable Rs. 1,499 registration fee within 30 minutes."
    )
    result = detect_hooks(msg, audience="student")
    found_ids = {h.category_id for h in result.hooks_detected}

    assert result.risk_level == "high"
    assert {"too_good_to_be_true", "payment_demand", "urgency"}.issubset(found_ids)


def test_legitimate_messages_stay_low_risk() -> None:
    clinic_msg = (
        "Reminder: Your dental checkup with Dr. Nair at City Care Clinic is scheduled for "
        "Tuesday, 10:30 AM. Call reception at 080-22334455 to reschedule."
    )
    bank_alert = (
        "Your A/c XX4821 is debited for Rs. 450.00 on 05-Dec at Metro Pharmacy via UPI. "
        "If you did not make this transaction, please call 1800-425-3800 or visit your nearest branch."
    )

    clinic_res = detect_hooks(clinic_msg)
    bank_res = detect_hooks(bank_alert)

    assert clinic_res.risk_level == "low"
    assert clinic_res.hooks_detected == []
    assert bank_res.risk_level == "low"
    assert bank_res.hooks_detected == []

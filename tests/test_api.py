"""Integration tests for Fraud Shield FastAPI endpoints."""

from __future__ import annotations

import json
from types import SimpleNamespace

from fastapi.testclient import TestClient


def test_serves_frontend_and_static_assets(client: TestClient) -> None:
    root_res = client.get("/")
    assert root_res.status_code == 200
    assert "Unhook: Spot the Hook" in root_res.text

    css_res = client.get("/static/styles.css")
    assert css_res.status_code == 200

    js_res = client.get("/static/app.js")
    assert js_res.status_code == 200


def test_health_endpoint_without_gemini_key(client: TestClient) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["database_ready"] is True
    assert body["gemini_configured"] is False
    assert body["gemini_model"] == "gemini-2.5-flash"


def test_analyze_works_without_gemini_key_and_persists_history(client: TestClient) -> None:
    # Sign up so private history returns this user's saved analysis
    signup_res = client.post(
        "/api/auth/signup",
        json={"name": "Test User", "email": "tester@example.com", "password": "TestPassword123"},
    )
    assert signup_res.status_code == 200

    payload = {
        "message": (
            "URGENT: Your bank account will be suspended in 2 hours. "
            "Share your OTP immediately to avoid permanent block."
        ),
        "channel": "sms",
        "audience": "elderly",
    }
    res = client.post("/api/analyze", json=payload)
    assert res.status_code == 200
    data = res.json()

    assert data["analysis_source"] == "rule_engine"
    assert data["risk_level"] == "high"
    assert data["risk_score"] >= 55
    assert len(data["hooks_detected"]) >= 2
    assert len(data["highlight_spans"]) >= 2
    assert len(data["action_steps"]) >= 1
    assert "Unhook Check" in data["family_share_text"]

    # Feedback submission
    fb_res = client.post(
        f"/api/analyses/{data['analysis_id']}/feedback",
        json={"helpful": True, "user_verdict": "scam"},
    )
    assert fb_res.status_code == 200
    assert fb_res.json()["helpful"] is True

    # History reflects saved entry
    hist_res = client.get("/api/history")
    assert hist_res.status_code == 200
    history = hist_res.json()
    assert len(history) == 1
    assert history[0]["id"] == data["analysis_id"]
    assert history[0]["helpful"] is True

    # Stats reflect saved entry
    stats_res = client.get("/api/stats")
    assert stats_res.status_code == 200
    stats = stats_res.json()
    assert stats["total_checks"] == 1
    assert stats["high_risk_count"] == 1
    assert len(stats["top_hooks"]) >= 1


def test_analyze_validates_short_message(client: TestClient) -> None:
    res = client.post("/api/analyze", json={"message": "hi", "channel": "sms", "audience": "general"})
    assert res.status_code == 422


def test_analyze_falls_back_cleanly_when_gemini_fails(
    gemini_client: TestClient,
    monkeypatch,
) -> None:
    def failing_client(*_args, **_kwargs):
        raise RuntimeError("Simulated Gemini outage")

    monkeypatch.setattr("app.gemini_service.genai.Client", failing_client)

    res = gemini_client.post(
        "/api/analyze",
        json={
            "message": "Hi Mom, I lost my phone. Send Rs. 15,000 via UPI urgently and don't tell Dad.",
            "channel": "whatsapp",
            "audience": "elderly",
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["analysis_source"] == "rule_engine"
    assert body["risk_level"] == "high"


def test_analyze_uses_gemini_hybrid_when_sdk_succeeds(
    gemini_client: TestClient,
    monkeypatch,
) -> None:
    fake_json = {
        "risk_level": "high",
        "risk_score": 92,
        "scam_type": "AI Voice-Clone Family Impersonation",
        "verdict_title": "STOP — Likely Family Impersonation Scam",
        "verdict_summary": "Someone is pretending to be your child with a sudden emergency so you send money quickly.",
        "hook_stage_warning": "They ask for secrecy and urgency so you do not verify with family.",
        "additional_hooks": [
            {
                "category_id": "secrecy",
                "category_name": "Secrecy & Isolation",
                "severity": "high",
                "matched_phrases": ["keep this between us"],
                "plain_explanation": "They asked you not to tell anyone else.",
                "why_scammers_use_it": "Keeping you quiet stops relatives from warning you.",
            }
        ],
        "action_steps": [
            "Do not transfer any money yet.",
            "Call your relative's real saved phone number.",
        ],
        "safe_reply_script": "I will call your regular phone number before sending anything.",
    }

    class FakeModels:
        def generate_content(self, **_kwargs):
            return SimpleNamespace(text=json.dumps(fake_json))

    class FakeClient:
        def __init__(self, **_kwargs):
            self.models = FakeModels()

    monkeypatch.setattr("app.gemini_service.genai.Client", FakeClient)

    res = gemini_client.post(
        "/api/analyze",
        json={
            "message": "Hi Mom, my phone broke. Please keep this between us and send Rs. 12,000 urgently.",
            "channel": "whatsapp",
            "audience": "elderly",
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["analysis_source"] == "gemini_hybrid"
    assert body["scam_type"] == "AI Voice-Clone Family Impersonation"
    assert body["risk_score"] >= 92
    assert any(span["phrase"].lower() == "keep this between us" for span in body["highlight_spans"])


def test_practice_scenarios_and_scoring(client: TestClient) -> None:
    all_res = client.get("/api/practice")
    assert all_res.status_code == 200
    scenarios = all_res.json()
    assert len(scenarios) >= 6

    elderly_res = client.get("/api/practice?persona=elderly")
    assert elderly_res.status_code == 200
    elderly_scenarios = elderly_res.json()
    assert len(elderly_scenarios) >= 1
    assert all(s["persona"] == "elderly" for s in elderly_scenarios)

    target = elderly_scenarios[0]
    submit_res = client.post(
        "/api/practice/submit",
        json={
            "scenario_id": target["id"],
            "guessed_is_scam": target["is_scam"],
            "selected_hooks": target["expected_hooks"][:1],
        },
    )
    assert submit_res.status_code == 200
    result = submit_res.json()
    assert result["correct_verdict"] is True
    assert result["total_attempts"] == 1
    assert result["correct_attempts"] == 1
    assert result["accuracy_percent"] == 100


def test_missing_records_return_404(client: TestClient) -> None:
    fb_res = client.post("/api/analyses/99999/feedback", json={"helpful": True})
    assert fb_res.status_code == 404

    prac_res = client.post(
        "/api/practice/submit",
        json={"scenario_id": 99999, "guessed_is_scam": True, "selected_hooks": []},
    )
    assert prac_res.status_code == 404

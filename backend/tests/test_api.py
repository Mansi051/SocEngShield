"""Pytest suite for the Social Engineering Detection FastAPI backend."""

from __future__ import annotations

import sys
import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture(scope="module")
def client():
    """Run FastAPI lifespan once for the module so models load once."""
    with TestClient(app) as test_client:
        yield test_client


def test_no_streamlit_or_heavy_ml_imported(client):
    assert "streamlit" not in sys.modules
    assert "torch" not in sys.modules
    assert "sentence_transformers" not in sys.modules
    assert "pandas" not in sys.modules
    assert "sklearn" not in sys.modules


def test_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["models_loaded"] is True
    assert data["model_name"] == "all-MiniLM-L6-v2"
    assert data["pattern_count"] > 0


def test_analyze_valid_message(client):
    response = client.post(
        "/analyze",
        json={
            "text": "URGENT: Your bank account has been suspended. Verify your credentials immediately at http://paypa1-verify.xyz"
        },
    )
    assert response.status_code == 200
    data = response.json()

    expected_keys = {
        "risk_level",
        "verdict_title",
        "attack_detected",
        "attack_type",
        "categories",
        "rag_confidence",
        "rule_confidence",
        "overall_confidence",
        "confidence_calculation",
        "per_signal_breakdown",
        "active_signals",
        "strong_signals",
        "fusion_meta",
        "why_flagged",
        "safe_indicators",
        "similar_attack_patterns",
        "dos",
        "donts",
        "urls",
        "url_score",
        "url_reasons",
        "highlighted_phrases",
    }
    assert expected_keys.issubset(data.keys())
    assert data["risk_level"] in {"SAFE", "LOW", "POTENTIAL", "HIGH"}
    assert 0.0 <= data["overall_confidence"] <= 100.0
    assert 0.0 <= data["rag_confidence"] <= 100.0
    assert 0.0 <= data["rule_confidence"] <= 100.0
    assert isinstance(data["per_signal_breakdown"], dict)
    assert set(data["per_signal_breakdown"].keys()) == {
        "urgency",
        "authority",
        "impersonation",
        "reward_lure",
        "fear_threat",
    }


@pytest.mark.parametrize("bad_text", ["", "   ", "\n\t  "])
def test_analyze_empty_or_whitespace_rejected(client, bad_text):
    response = client.post("/analyze", json={"text": bad_text})
    assert response.status_code == 422


def test_analyze_exceeds_max_length_rejected(client):
    response = client.post("/analyze", json={"text": "a" * 5001})
    assert response.status_code == 422


@pytest.mark.parametrize(
    ("message", "category_label"),
    [
        (
            "FINAL WARNING: Your IRS tax filing has been flagged. Arrest warrant issued unless you pay via gift card within 2 hours.",
            "phishing_gov",
        ),
        (
            "Hi, this is John from IT Security. Reply with your password and 6-digit OTP code immediately to avoid account termination.",
            "phishing_it_otp",
        ),
        (
            "Congratulations! You won a $5,000 Walmart gift card. Click http://claim-prize.xyz/win to enter your bank details.",
            "phishing_reward",
        ),
        (
            "Team standup is at 10 AM tomorrow. Please review the meeting notes before joining.",
            "benign_work",
        ),
        (
            "Your dentist appointment is confirmed for Thursday 2 PM.",
            "benign_appointment",
        ),
    ],
)
def test_analyze_sample_messages_response_shape(client, message, category_label):
    response = client.post("/analyze", json={"text": message})
    assert response.status_code == 200, f"Unexpected status for {category_label}"
    data = response.json()

    assert data["risk_level"] in {"SAFE", "LOW", "POTENTIAL", "HIGH"}
    assert isinstance(data["attack_detected"], bool)
    assert isinstance(data["verdict_title"], str) and len(data["verdict_title"]) > 0
    assert 0.0 <= data["rag_confidence"] <= 100.0
    assert 0.0 <= data["rule_confidence"] <= 100.0
    assert 0.0 <= data["overall_confidence"] <= 100.0
    assert isinstance(data["categories"], list)
    assert isinstance(data["why_flagged"], list)
    assert isinstance(data["safe_indicators"], list)
    assert isinstance(data["dos"], list) and len(data["dos"]) >= 1
    assert isinstance(data["donts"], list) and len(data["donts"]) >= 1
    assert isinstance(data["similar_attack_patterns"], list)
    assert isinstance(data["highlighted_phrases"], list)
    assert set(data["per_signal_breakdown"].keys()) == {
        "urgency",
        "authority",
        "impersonation",
        "reward_lure",
        "fear_threat",
    }

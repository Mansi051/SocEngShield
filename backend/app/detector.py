"""
Framework-independent detection service module.

Loads the sentence-transformer embedding model, knowledge base, and external
patterns once at startup and exposes `load_models()` and `analyze(text)`.
No Streamlit or web-framework dependencies.
"""

from __future__ import annotations

import logging
import re
import threading
from typing import Any, Dict, List, Optional

from .engine.nlp_pipeline.integrated_detector import IntegratedSocialEngineeringDetector
from .engine.nlp_pipeline.knowledge_base import (
    INDIA_GENERATED_PATTERN_COUNT,
    SOCIAL_ENGINEERING_DATASET,
)
from .engine.nlp_pipeline.rag_detector import get_detector
from .engine.security_logic.rule_engine import analyze_text
from .engine.security_logic.signal_fusion import fuse_signals

logger = logging.getLogger(__name__)

_MODEL_NAME = "all-MiniLM-L6-v2"

_init_lock = threading.Lock()
_detector: Optional[IntegratedSocialEngineeringDetector] = None
_runtime_meta: Dict[str, Any] = {}

_VERDICT_MAP = {
    "HIGH": "HIGH THREAT DETECTED",
    "POTENTIAL": "POTENTIAL THREAT DETECTED",
    "LOW": "LOW RISK MESSAGE",
    "SAFE": "MESSAGE IS SAFE",
}

_HIGHLIGHT_PATTERNS = {
    "urgency": [
        r"(urgent(?:ly)?|immediate(?:ly)?|right now|act now|within \d+ (?:hour|minute|day|second)s?)",
        r"(expires?|expir(?:ing|ation)|deadline|limited time|hurry|asap|don't delay|don't wait)",
        r"(final warning|final notice|last chance|time(?:-| )sensitive|respond (?:now|today|immediately))",
        r"(must (?:act|respond|verify|confirm)|required (?:now|immediately)|action required)",
        r"(running out|ends (?:today|soon|tonight)|only \d+ (?:left|remaining|hours?|days?)|quick)",
        r"(do it now|immediately|attention|promptly|without delay|crucial|critical time)",
    ],
    "fear_threat": [
        r"(suspended|terminated|legal action|court|police|arrest|frozen|blocked|deactivated)",
        r"(hacked|compromised|breach(?:ed)?|investigation|prosecution|warning|alert)",
        r"(unauthorized|suspicious (?:activity|login|access)|security (?:alert|warning|issue))",
        r"(permanent(?:ly)?|will be (?:closed|locked|deleted|terminated)|restrict(?:ed|ion))",
        r"(consequences|penalty|penalties|violation|violated|failure to comply)",
    ],
    "reward_lure": [
        r"(won|winner|prize|reward|congratulations|lottery|gift card|free|cashback)",
        r"(refund|claim|bonus|selected|lucky|exclusive (?:offer|deal|access))",
        r"(limited (?:offer|deal)|special (?:offer|promotion)|discount|savings)",
        r"(\$\d+|\d+\s*(?:dollars|usd|gbp|euro)|\d+%\s*off|complimentary)",
    ],
    "authority": [
        r"(ceo|cfo|cto|director|manager|executive|president|vice president|vp)",
        r"(it department|security team|admin(?:istrator)?|official|government|federal)",
        r"(irs|fbi|cia|dhs|tax (?:authority|office)|police department)",
        r"(microsoft|apple|google|amazon|paypal|netflix|bank of|wells fargo|chase)",
        r"(hr department|human resources|compliance|legal department|internal)",
    ],
    "impersonation": [
        r"(verify your|confirm your|update your|validate your|authenticate your)",
        r"(click (?:here|below|this link)|log\s*in|sign\s*in|access your)",
        r"(account|password|credentials|security (?:check|code)|identity verification)",
        r"(ssn|social security|credit card|bank (?:account|details)|routing number)",
        r"(reset your|recover your|unlock your|secure your)",
    ],
}


def _to_rag_patterns(patterns: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Normalize external patterns into detector-compatible schema."""
    normalized: List[Dict[str, Any]] = []
    for item in patterns:
        text = item.get("text")
        if not text:
            continue
        if all(k in item for k in ("label", "category", "confidence")):
            normalized.append(item)
            continue
        normalized.append(
            {
                "text": text,
                "label": "social_engineering",
                "category": item.get("label", "generic_phishing"),
                "confidence": 0.85,
            }
        )
    return normalized


def _sentence_case(text: str) -> str:
    if not text:
        return text
    for index, char in enumerate(text):
        if char.isalpha():
            return text[:index] + char.upper() + text[index + 1 :]
    return text


def _filter_similar_patterns(
    similar_patterns: List[Dict[str, Any]],
    max_items: int = 5,
    min_similarity: float = 50.0,
) -> List[Dict[str, Any]]:
    """Filter similar patterns to remove duplicates and low-similarity matches."""
    if not similar_patterns:
        return []

    def similarity_value(item: Dict[str, Any]) -> float:
        raw = float(item.get("similarity", 0.0))
        return raw * 100.0 if raw <= 1.0 else raw

    ordered = sorted(similar_patterns, key=similarity_value, reverse=True)
    selected: List[Dict[str, Any]] = []

    for item in ordered:
        text = str(item.get("text", "")).strip()
        if not text:
            continue
        sim_val = similarity_value(item)
        if sim_val < min_similarity:
            continue

        cand_tokens = set(re.findall(r"[a-z0-9]+", text.lower()))
        is_duplicate = False
        for chosen in selected:
            chosen_tokens = set(re.findall(r"[a-z0-9]+", chosen["text"].lower()))
            if not cand_tokens or not chosen_tokens:
                continue
            jacc = len(cand_tokens & chosen_tokens) / max(1, len(cand_tokens | chosen_tokens))
            if jacc >= 0.82:
                is_duplicate = True
                break

        if is_duplicate:
            continue

        selected.append(
            {
                "text": _sentence_case(text),
                "category": str(item.get("category", "unknown")),
                "similarity": round(sim_val, 2),
            }
        )
        if len(selected) >= max_items:
            break

    return selected


def _concise_explanations(why_flagged: List[str]) -> List[str]:
    """Apply the same concise deduplication used in the dashboard."""
    concise: List[str] = []
    seen = set()
    skip_prefixes = (
        "rag category signal",
        "top similarity is",
        "this matches known patterns",
    )
    for item in why_flagged:
        norm = item.strip()
        key = norm.lower()
        if not norm or key in seen:
            continue
        if any(key.startswith(prefix) for prefix in skip_prefixes):
            continue
        seen.add(key)
        concise.append(norm)
        if len(concise) == 4:
            break
    return concise


def _build_safe_indicators(
    risk: str,
    rag_score: float,
    rule_score: float,
    fused_output: Dict[str, Any],
) -> List[str]:
    if risk != "SAFE":
        return []

    safe_indicators: List[str] = []
    breakdown = fused_output.get("per_signal_breakdown", {})
    inactive_signals = [
        name for name, data in breakdown.items() if data.get("score", 0) < 0.15
    ]

    if "urgency" in inactive_signals:
        safe_indicators.append("No urgent or time-pressure language detected")
    if "fear_threat" in inactive_signals:
        safe_indicators.append("No threatening or fear-inducing content")
    if "impersonation" in inactive_signals:
        safe_indicators.append("No suspicious identity claims")
    if "authority" in inactive_signals:
        safe_indicators.append("No coercive authority language")
    if "reward_lure" in inactive_signals:
        safe_indicators.append("No suspicious reward or prize claims")

    if rag_score < 25:
        safe_indicators.append("Low semantic similarity to known attack patterns")
    if rule_score < 25:
        safe_indicators.append("No significant behavioral red flags")

    if not safe_indicators:
        safe_indicators.append("Message passed all safety checks")

    return safe_indicators[:5]


def _extract_highlighted_phrases(text: str, signals: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract non-overlapping character spans for suspicious phrases in active signals."""
    candidates: List[Dict[str, Any]] = []
    for signal_name, signal_data in signals.items():
        if not signal_data.get("is_active", False):
            continue
        for pattern in _HIGHLIGHT_PATTERNS.get(signal_name, []):
            for match in re.finditer(pattern, text, flags=re.IGNORECASE):
                if match.start() < match.end():
                    candidates.append(
                        {
                            "start": match.start(),
                            "end": match.end(),
                            "text": match.group(0),
                            "signal": signal_name,
                        }
                    )

    # Sort by earliest start, then longest span, and drop overlaps for clean rendering
    candidates.sort(key=lambda item: (item["start"], -(item["end"] - item["start"])))
    non_overlapping: List[Dict[str, Any]] = []
    last_end = 0
    for item in candidates:
        if item["start"] >= last_end:
            non_overlapping.append(item)
            last_end = item["end"]
    return non_overlapping


def load_models() -> Dict[str, Any]:
    """
    Load the embedding model, knowledge base, external datasets, and detector once.
    Thread-safe and idempotent across repeated calls.
    """
    global _detector, _runtime_meta

    if _detector is not None:
        return _runtime_meta

    with _init_lock:
        if _detector is not None:
            return _runtime_meta

        try:
            from .engine.nlp_pipeline.external_dataset.sms_dataset import SMS_DATASET
        except (ImportError, ModuleNotFoundError):
            SMS_DATASET = []

        try:
            from .engine.nlp_pipeline.external_dataset.category_dataset import CATEGORY_DATASET
        except (ImportError, ModuleNotFoundError):
            CATEGORY_DATASET = []

        rag = get_detector()
        sms_patterns = _to_rag_patterns(SMS_DATASET)
        category_patterns = _to_rag_patterns(CATEGORY_DATASET)
        combined_patterns = SOCIAL_ENGINEERING_DATASET + sms_patterns + category_patterns

        logger.info(
            "Loaded pattern sources: core=%d, sms=%d, category=%d, total=%d",
            len(SOCIAL_ENGINEERING_DATASET),
            len(sms_patterns),
            len(category_patterns),
            len(combined_patterns),
        )
        rag.add_patterns(combined_patterns)

        _detector = IntegratedSocialEngineeringDetector()
        _runtime_meta = {
            "model_name": _MODEL_NAME,
            "kb_core_count": len(SOCIAL_ENGINEERING_DATASET),
            "india_generated_count": INDIA_GENERATED_PATTERN_COUNT,
            "sms_count": len(sms_patterns),
            "category_count": len(category_patterns),
            "combined_count": len(combined_patterns),
        }
        return _runtime_meta


def is_loaded() -> bool:
    """Return True once models and pattern embeddings are initialized."""
    return _detector is not None


def get_status() -> Dict[str, Any]:
    """Return current initialization metadata for health checks."""
    return {
        "models_loaded": _detector is not None,
        **_runtime_meta,
    }


def analyze(text: str) -> Dict[str, Any]:
    """
    Analyze a message using the hybrid RAG + rule engine + signal fusion pipeline.

    Raises:
        ValueError: If `text` is empty or whitespace-only.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Input text must be a non-empty string.")

    if _detector is None:
        load_models()

    assert _detector is not None
    raw = _detector.analyze_message(text)
    rule_output = analyze_text(text)
    fused_output = fuse_signals(
        rule_output,
        raw["rag_confidence"],
        raw.get("categories", []),
    )

    risk = str(raw.get("risk_level", "SAFE")).strip().upper()
    rag_score = float(raw["rag_confidence"])
    rule_score = float(raw["rule_confidence"])
    final_score = float(raw["overall_confidence"])
    breakdown = fused_output.get("per_signal_breakdown", {})

    url_ctx = raw.get("context", {}).get("url", {})
    urls = list(url_ctx.get("urls", []))
    url_score = float(url_ctx.get("score", 0.0))
    url_reasons = list(url_ctx.get("reasons", []))

    similar_patterns = _filter_similar_patterns(
        raw.get("similar_attack_patterns", []),
        max_items=5,
        min_similarity=50.0,
    )

    return {
        "risk_level": risk,
        "verdict_title": _VERDICT_MAP.get(risk, "MESSAGE IS SAFE"),
        "attack_detected": bool(raw.get("attack_detected", False)),
        "attack_type": raw.get("attack_type"),
        "categories": list(raw.get("categories", [])),
        "rag_confidence": round(rag_score, 2),
        "rule_confidence": round(rule_score, 2),
        "overall_confidence": round(final_score, 2),
        "confidence_calculation": str(raw.get("confidence_calculation", "")),
        "per_signal_breakdown": breakdown,
        "active_signals": list(fused_output.get("active_signals", [])),
        "strong_signals": list(fused_output.get("strong_signals", [])),
        "fusion_meta": fused_output.get("fusion_meta", {}),
        "why_flagged": _concise_explanations(raw.get("why_flagged", [])),
        "safe_indicators": _build_safe_indicators(risk, rag_score, rule_score, fused_output),
        "similar_attack_patterns": similar_patterns,
        "dos": list(raw.get("dos", [])),
        "donts": list(raw.get("donts", [])),
        "urls": urls,
        "url_score": round(url_score, 2),
        "url_reasons": url_reasons,
        "highlighted_phrases": _extract_highlighted_phrases(text, breakdown),
    }

"""Pydantic request and response schemas for the detection API."""

from __future__ import annotations

from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator


class AnalyzeRequest(BaseModel):
    """Input payload for POST /analyze."""

    text: str = Field(
        ...,
        min_length=1,
        max_length=5000,
        description="Message text to analyze for social engineering indicators.",
    )

    @field_validator("text")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Message text must not be empty or whitespace only.")
        return value


class SignalBreakdownItem(BaseModel):
    """Score and metadata for an individual manipulation signal."""

    score: float
    confidence: float
    strength: Literal["low", "medium", "high"]
    is_active: bool
    evidence: List[str] = Field(default_factory=list)
    ml_boosted: bool = False
    agreement: bool = False


class FusionMeta(BaseModel):
    """Metadata describing agreement between ML (RAG) and rule signals."""

    agreements: List[str] = Field(default_factory=list)
    ml_only: List[str] = Field(default_factory=list)
    rule_only: List[str] = Field(default_factory=list)


class SimilarPattern(BaseModel):
    """Matched attack pattern retrieved from the RAG knowledge base."""

    text: str
    category: str
    similarity: float


class HighlightedPhrase(BaseModel):
    """Character span for highlighting suspicious phrases safely in the UI."""

    start: int
    end: int
    text: str
    signal: str


class AnalyzeResponse(BaseModel):
    """Structured analysis output returned by POST /analyze."""

    risk_level: Literal["SAFE", "LOW", "POTENTIAL", "HIGH"]
    verdict_title: str
    attack_detected: bool
    attack_type: Optional[str] = None
    categories: List[str] = Field(default_factory=list)
    rag_confidence: float
    rule_confidence: float
    overall_confidence: float
    confidence_calculation: str
    per_signal_breakdown: Dict[str, SignalBreakdownItem]
    active_signals: List[str] = Field(default_factory=list)
    strong_signals: List[str] = Field(default_factory=list)
    fusion_meta: FusionMeta
    why_flagged: List[str] = Field(default_factory=list)
    safe_indicators: List[str] = Field(default_factory=list)
    similar_attack_patterns: List[SimilarPattern] = Field(default_factory=list)
    dos: List[str] = Field(default_factory=list)
    donts: List[str] = Field(default_factory=list)
    urls: List[str] = Field(default_factory=list)
    url_score: float = 0.0
    url_reasons: List[str] = Field(default_factory=list)
    highlighted_phrases: List[HighlightedPhrase] = Field(default_factory=list)


class HealthResponse(BaseModel):
    """Health check response returned by GET /health."""

    status: Literal["ok", "initializing"]
    models_loaded: bool
    model_name: Optional[str] = None
    pattern_count: int = 0

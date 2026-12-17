"""
RAG-based Social Engineering Detection — v6.0 (ONNX / FastEmbed backend).
Returns ONLY: rag_confidence (0-100) and voted_category.
"""

import hashlib
import logging
import math
import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
from fastembed import TextEmbedding

logger = logging.getLogger(__name__)

_DEFAULT_EMBEDDINGS_PATH = (
    Path(__file__).resolve().parent.parent / "pattern_embeddings.npz"
)


def _vector_match(query_emb: np.ndarray, corpus_emb: np.ndarray) -> np.ndarray:
    """Compute cosine similarity matrix without scikit-learn/scipy."""
    q = np.asarray(query_emb, dtype=np.float32)
    c = np.asarray(corpus_emb, dtype=np.float32)
    if q.ndim == 1:
        q = q.reshape(1, -1)
    q_norm = np.linalg.norm(q, axis=1, keepdims=True)
    c_norm = np.linalg.norm(c, axis=1, keepdims=True)
    q_unit = q / np.clip(q_norm, a_min=1e-12, a_max=None)
    c_unit = c / np.clip(c_norm, a_min=1e-12, a_max=None)
    return q_unit @ c_unit.T


def compute_patterns_hash(texts: List[str]) -> str:
    """Return a deterministic SHA-256 digest of the ordered pattern texts."""
    h = hashlib.sha256()
    for t in texts:
        h.update(t.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()


class RAGSocialEngineeringDetector:

    THREAT_KW = [
        "legal action", "court", "police", "fir filed", "fir has been filed",
        "arrest", "investigation", "permanently closed", "terminated",
        "account frozen", "account has been frozen", "service termination",
        "aadhaar misuse", "aadhaar", "pan blocked", "pan card",
        "sim deactivated", "sim card", "bank account frozen",
        "money laundering", "prosecution", "seized", "non-bailable",
        "blacklisted", "look-out notice", "cyber cell",
        "suspended", "hacked", "compromised", "ransomware",
        "encrypted", "dark web", "webcam", "browsing activity",
        "leaked", "breach", "income tax", "frozen",
        "permanently", "deactivated", "share info", "credentials",
        "login details", "financial",
    ]

    DEADLINE_KW = [
        "immediately", "within 24 hours", "within 48 hours",
        "right now", "act now", "in 1 hour", "in 2 hours",
        "within the next", "before authorities", "final warning",
        "within 10 minutes", "in 10 minutes", "in 30 minutes",
        "30 minutes", "last warning", "last chance", "expires",
    ]

    SAFE_CONTEXT = [
        "announced", "reported", "mentioned",
        "during today", "presentation", "product launch",
        "press release", "scheduled maintenance",
        "no action required", "no action is needed",
    ]

    def __init__(self, model_name: str = "all-MiniLM-L6-v2"):
        fastembed_name = (
            model_name
            if "/" in model_name
            else f"sentence-transformers/{model_name}"
        )
        cache_dir = os.getenv("FASTEMBED_CACHE_PATH") or None
        logger.info("Loading ONNX embedding model via fastembed: %s", fastembed_name)
        self.embedder = TextEmbedding(model_name=fastembed_name, cache_dir=cache_dir)
        self.patterns: List[str] = []
        self.embeddings: Optional[np.ndarray] = None
        self.metadatas: List[Dict] = []
        logger.info("RAG Detector ready.")

    def _encode(self, texts: List[str], batch_size: int = 64) -> np.ndarray:
        if not texts:
            return np.zeros((0, 384), dtype=np.float32)
        vecs = list(self.embedder.embed(texts, batch_size=batch_size))
        return np.asarray(vecs, dtype=np.float32)

    def add_patterns(
        self,
        patterns: List[Dict],
        embeddings_path: Optional[Path] = _DEFAULT_EMBEDDINGS_PATH,
    ):
        texts = [p["text"] for p in patterns]
        expected_hash = compute_patterns_hash(texts)

        loaded_precomputed = False
        if embeddings_path is not None and Path(embeddings_path).exists():
            try:
                cached = np.load(embeddings_path, allow_pickle=False)
                cached_hash = str(cached["pattern_sha256"].item())
                cached_embs = np.asarray(cached["embeddings"], dtype=np.float32)
                if cached_hash == expected_hash and cached_embs.shape[0] == len(texts):
                    self.embeddings = cached_embs
                    loaded_precomputed = True
                    logger.info(
                        "Loaded precomputed pattern embeddings (%s) from %s",
                        cached_embs.shape,
                        embeddings_path,
                    )
                else:
                    logger.warning(
                        "Precomputed pattern embeddings hash/shape mismatch; recomputing."
                    )
            except Exception as exc:
                logger.warning("Failed to load precomputed embeddings: %s", exc)

        if not loaded_precomputed:
            self.embeddings = self._encode(texts)

        self.patterns = texts
        self.metadatas = [
            {
                "label": p["label"],
                "category": (
                    "fear_threat"
                    if p["category"] in ("psychological_coercion", "fear_threat_severe")
                    else p["category"]
                ),
                "base_conf": p["confidence"],
            }
            for p in patterns
        ]
        logger.info("Knowledge base: %d patterns loaded.", len(patterns))

    def detect(self, message: str) -> Tuple[float, str]:
        """
        Returns:
            rag_confidence: float 0-100 (probability message is malicious)
            voted_category: str (neighbor-voted category signal)
        """
        emb = self._encode([message])
        scores = _vector_match(emb, self.embeddings)[0]
        top_idx = np.argsort(scores)[::-1][:5]
        top_score = float(scores[top_idx[0]]) if top_idx.size else 0.0

        msg = message.lower()
        n_threat = sum(1 for kw in self.THREAT_KW if kw in msg)
        has_deadline = any(kw in msg for kw in self.DEADLINE_KW)
        is_safe_ctx = any(p in msg for p in self.SAFE_CONTEXT) and n_threat == 0

        # Convert top embedding score to malicious probability
        if top_score <= 0:
            prob = 0.0
        else:
            prob = 1.0 / (1.0 + math.exp(-9.0 * (top_score - 0.40)))
            prob *= 0.92

        if top_score < 0.30:
            prob = min(prob, 0.15)
        if is_safe_ctx:
            prob = min(prob, 0.25)

        # Neighbor agreement
        metas = [self.metadatas[i] for i in top_idx]
        n_attack = sum(1 for m in metas if m["label"] == "social_engineering")
        agreement = n_attack / max(len(metas), 1)
        if agreement >= 0.7 and prob > 0.20:
            prob = min(prob * 1.18, 0.95)

        # Threat keyword floors
        if n_threat >= 2 and has_deadline:
            prob = max(prob, 0.75)
        elif n_threat >= 2:
            prob = max(prob, 0.60)
        elif n_threat >= 1 and has_deadline:
            prob = max(prob, 0.55)
        elif n_threat >= 1:
            prob = max(prob, 0.40)

        # Neighbor vote for category
        cat_scores: Dict[str, float] = {}
        for i in top_idx:
            m = self.metadatas[i]
            s = float(scores[i])
            cat = m["category"]
            if cat in ("psychological_coercion", "fear_threat_severe"):
                cat = "fear_threat"
            if m["label"] == "social_engineering":
                cat_scores[cat] = cat_scores.get(cat, 0.0) + s * m["base_conf"]

        voted_cat = max(cat_scores, key=cat_scores.get) if cat_scores else "unknown"
        rag_confidence = round(max(0.0, min(100.0, prob * 100)), 2)

        return rag_confidence, voted_cat

    def retrieve_top_k(self, message: str, k: int = 5) -> List[Dict]:
        """
        Returns top-k similar knowledge base examples with metadata.
        This is read-only retrieval for explainability and does not affect scoring.
        """
        emb = self._encode([message])
        scores = _vector_match(emb, self.embeddings)[0]
        top_idx = np.argsort(scores)[::-1][:k]

        results: List[Dict] = []
        for i in top_idx:
            meta = self.metadatas[i]
            results.append(
                {
                    "text": self.patterns[i],
                    "label": meta["label"],
                    "category": meta["category"],
                    "base_confidence": meta["base_conf"],
                    "similarity": round(float(scores[i]), 4),
                }
            )

        return results


_instance = None


def get_detector() -> RAGSocialEngineeringDetector:
    global _instance
    if _instance is None:
        _instance = RAGSocialEngineeringDetector()
    return _instance

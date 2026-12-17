"""
Precompute static RAG pattern embeddings at Docker build time (or ahead of runtime).

Generates `app/engine/pattern_embeddings.npz` alongside downloading the ONNX
`sentence-transformers/all-MiniLM-L6-v2` weights so container startup loads
all 2,072 pattern vectors directly from disk without encoding at runtime.
"""

from __future__ import annotations

import logging
from pathlib import Path

import numpy as np

from .detector import _to_rag_patterns
from .engine.nlp_pipeline.external_dataset.category_dataset import CATEGORY_DATASET
from .engine.nlp_pipeline.external_dataset.sms_dataset import SMS_DATASET
from .engine.nlp_pipeline.knowledge_base import SOCIAL_ENGINEERING_DATASET
from .engine.nlp_pipeline.rag_detector import (
    _DEFAULT_EMBEDDINGS_PATH,
    compute_patterns_hash,
    get_detector,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
logger = logging.getLogger("soceng.precompute")


def precompute(output_path: Path = _DEFAULT_EMBEDDINGS_PATH) -> Path:
    rag = get_detector()
    combined = (
        SOCIAL_ENGINEERING_DATASET
        + _to_rag_patterns(SMS_DATASET)
        + _to_rag_patterns(CATEGORY_DATASET)
    )
    texts = [p["text"] for p in combined]
    pattern_hash = compute_patterns_hash(texts)

    logger.info("Encoding %d static patterns into %s...", len(texts), output_path)
    embeddings = rag._encode(texts)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    np.savez(
        output_path,
        embeddings=embeddings,
        pattern_sha256=np.array(pattern_hash),
    )
    size_mb = output_path.stat().st_size / (1024 * 1024)
    logger.info(
        "Saved precomputed embeddings: shape=%s, size=%.2f MB",
        embeddings.shape,
        size_mb,
    )
    return output_path


if __name__ == "__main__":
    precompute()

"""
External SMS/Text Spam Dataset - Expanded RAG Pattern Coverage
Loaded from: external_dataset/spam.csv

Source: UCI SMS Spam Collection Dataset
Format: v1 (label), v2 (message)

This dataset is used ONLY to expand RAG pattern coverage and does NOT modify
the original SOCIAL_ENGINEERING_DATASET or system scoring logic.
"""

import csv
import logging
import os
from typing import Dict, List

logger = logging.getLogger(__name__)


def _load_and_preprocess_sms() -> List[Dict]:
    """
    Load spam.csv, preprocess, and convert to RAG format without pandas.

    Returns:
        List of patterns in RAG format: [{"text": ..., "label": ..., "category": ..., "confidence": ...}, ...]
    """
    try:
        current_dir = os.path.dirname(os.path.abspath(__file__))
        csv_path = os.path.join(current_dir, "spam.csv")

        if not os.path.exists(csv_path):
            logger.warning("SMS dataset not found at %s. Skipping SMS pattern expansion.", csv_path)
            return []

        unique_messages: List[str] = []
        seen = set()

        with open(csv_path, "r", encoding="latin-1", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                if row.get("v1") != "spam":
                    continue
                raw_msg = row.get("v2")
                if raw_msg is None:
                    continue
                msg_clean = str(raw_msg).lower().strip()
                if not msg_clean or msg_clean in seen:
                    continue
                seen.add(msg_clean)
                unique_messages.append(msg_clean)

        max_samples = min(750, len(unique_messages))
        unique_messages = unique_messages[:max_samples]

        sms_patterns = [
            {
                "text": msg,
                "label": "social_engineering",
                "category": "generic_phishing",
                "confidence": 0.85,
            }
            for msg in unique_messages
        ]
        logger.info("SMS_DATASET initialized with %d patterns", len(sms_patterns))
        return sms_patterns

    except Exception as exc:
        logger.warning("Error loading SMS dataset: %s", exc)
        return []


SMS_DATASET = _load_and_preprocess_sms()

"""
External category-labeled phishing dataset loader.
Loads phishing_dataset_with_category.csv and prepares CATEGORY_DATASET
for RAG pattern expansion without modifying the original knowledge base.
"""

import csv
import logging
import os
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

_ALLOWED_CATEGORIES = {
    "urgency",
    "authority",
    "impersonation",
    "reward_lure",
    "fear_threat",
}


def _find_column(columns: List[str], candidates: List[str]) -> Optional[str]:
    normalized = {str(col).strip().lower(): col for col in columns}
    for name in candidates:
        if name in normalized:
            return normalized[name]
    return None


def _normalize_category(raw_value: object) -> str:
    val = str(raw_value).strip().lower()

    if val in _ALLOWED_CATEGORIES:
        return val

    alias_map = {
        "urgent": "urgency",
        "time_pressure": "urgency",
        "pressure": "urgency",
        "official": "authority",
        "government": "authority",
        "bank": "authority",
        "spoofing": "impersonation",
        "brand_impersonation": "impersonation",
        "prize": "reward_lure",
        "lottery": "reward_lure",
        "reward": "reward_lure",
        "threat": "fear_threat",
        "fear": "fear_threat",
        "coercion": "fear_threat",
    }
    return alias_map.get(val, "generic_phishing")


def _read_csv_rows(csv_path: str) -> tuple[List[str], List[Dict[str, str]]]:
    for encoding in ("utf-8", "latin-1"):
        try:
            with open(csv_path, "r", encoding=encoding, newline="") as fh:
                reader = csv.DictReader(fh)
                fieldnames = list(reader.fieldnames or [])
                rows = list(reader)
                return fieldnames, rows
        except UnicodeDecodeError:
            continue
    return [], []


def _load_and_preprocess_category_dataset(max_samples: int = 700) -> List[Dict]:
    """
    Load, clean, deduplicate and cap the category dataset without pandas.

    Output format:
        [{"text": "...", "label": "urgency|authority|...|generic_phishing"}, ...]
    """
    try:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        csv_path = os.path.join(base_dir, "phishing_dataset_with_category.csv")

        if not os.path.exists(csv_path):
            logger.warning("Category dataset not found at %s. Skipping.", csv_path)
            return []

        columns, rows = _read_csv_rows(csv_path)
        if not rows:
            logger.warning("Category dataset is empty. Skipping.")
            return []

        text_col = _find_column(columns, ["text", "message", "content", "body", "v2"])
        category_col = _find_column(columns, ["category", "class", "attack_type", "type", "label"])
        label_col = _find_column(columns, ["label", "target", "is_phishing", "phishing"])

        if text_col is None:
            logger.warning("No text/message column found in category dataset. Skipping.")
            return []

        phishing_values = {"phishing", "spam", "1", "true", "yes", "malicious", "scam"}
        if label_col is not None and any(
            str(r.get(label_col, "")).strip().lower() in phishing_values for r in rows
        ):
            selected_rows = [
                r for r in rows if str(r.get(label_col, "")).strip().lower() in phishing_values
            ]
        else:
            selected_rows = rows

        patterns: List[Dict] = []
        seen = set()
        for row in selected_rows:
            raw_text = row.get(text_col)
            if raw_text is None:
                continue
            text_clean = str(raw_text).lower().strip()
            if not text_clean or text_clean in seen:
                continue
            seen.add(text_clean)

            mapped_cat = (
                _normalize_category(row.get(category_col, ""))
                if category_col is not None
                else "generic_phishing"
            )
            patterns.append({"text": text_clean, "label": mapped_cat})
            if len(patterns) >= max_samples:
                break

        logger.info("Category dataset loaded: %d samples", len(patterns))
        return patterns

    except Exception as exc:
        logger.warning("Error loading category dataset: %s", exc)
        return []


CATEGORY_DATASET = _load_and_preprocess_category_dataset()

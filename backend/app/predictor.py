"""Inference helpers for the persisted PhishGuard text classifier."""

from __future__ import annotations

import os
import re
from pathlib import Path

import joblib

from .ml_pipeline import ARTIFACT_DIR, detect_language, extract_url_features

DEFAULT_MODEL_PATH = ARTIFACT_DIR / "phishing_classifier.joblib"
SUSPICIOUS_PHRASES = (
    r"\botp\b", r"\bpin\b", r"\bcvv\b", r"\bpassword\b", r"\bkyc\b",
    r"account.{0,20}(blocked|suspend|verify)", r"(urgent|immediate).{0,30}",
    r"collect request", r"registration fee", r"processing fee",
    r"ஓடிபி", r"கடவுச்சொல்", r"கேஒய்சி", r"உடனடியாக", r"அவசரம்",
    r"otp ah", r"pin enter", r"anupunga", r"anuppunga", r"verify pannunga",
)
_bundle_cache: dict[str, tuple[float, dict]] = {}


def _load_bundle(model_path: str | Path | None = None) -> dict | None:
    path = Path(model_path or os.getenv("PHISHGUARD_MODEL_PATH", DEFAULT_MODEL_PATH)).resolve()
    if not path.is_file():
        return None
    modified = path.stat().st_mtime
    cached = _bundle_cache.get(str(path))
    if cached and cached[0] == modified:
        return cached[1]
    bundle = joblib.load(path)
    if not isinstance(bundle, dict) or not {"pipeline", "label_encoder", "model_version"} <= bundle.keys():
        raise ValueError(f"Invalid PhishGuard model bundle: {path}")
    _bundle_cache[str(path)] = (modified, bundle)
    return bundle


def predict_message(text: str, model_path: str | Path | None = None) -> dict:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Message text must not be empty")
    urls = extract_url_features(text)
    base = {
        "available": False,
        "predicted_label": None,
        "class_probabilities": {},
        "confidence": None,
        "suspicious_phrases": [
            match.group(0) for pattern in SUSPICIOUS_PHRASES
            for match in re.finditer(pattern, text, flags=re.IGNORECASE)
        ],
        "detected_language": detect_language(text),
        "urls": urls["urls"],
        "url_features": urls["features"],
        "model_version": None,
        "confidence_note": "Model confidence is not proof of safety.",
    }
    bundle = _load_bundle(model_path)
    if bundle is None:
        base["note"] = "The trained phishing classifier is not available yet."
        return base

    encoded_probabilities = bundle["pipeline"].predict_proba([text])[0]
    classes = bundle["label_encoder"].inverse_transform(
        bundle["pipeline"].named_steps["classifier"].classes_.astype(int)
    )
    probabilities = {
        str(label): float(probability)
        for label, probability in zip(classes, encoded_probabilities)
    }
    predicted = max(probabilities, key=probabilities.get)
    base.update(
        {
            "available": True,
            "predicted_label": predicted,
            "class_probabilities": probabilities,
            "confidence": float(probabilities[predicted]),
            "model_version": bundle["model_version"],
        }
    )
    return base


def predict_message_labels(
    texts: list[str], model_path: str | Path | None = None
) -> list[str] | None:
    """Return classifier labels for a batch, or None when no model is installed."""
    if any(not isinstance(text, str) or not text.strip() for text in texts):
        raise ValueError("Message text must not be empty")
    if not texts:
        return []
    bundle = _load_bundle(model_path)
    if bundle is None:
        return None
    encoded_predictions = bundle["pipeline"].predict(texts)
    decoded_predictions = bundle["label_encoder"].inverse_transform(
        encoded_predictions.astype(int)
    )
    return [str(label) for label in decoded_predictions]

"""Unicode-preserving text preprocessing, grouped training, and evaluation."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

import joblib
import numpy as np
from PIL import Image, ImageDraw, ImageFont
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import LabelEncoder

from .dataset_generator import validate_dataset

ARTIFACT_DIR = Path(
    os.getenv("PHISHGUARD_ML_DIR", Path(__file__).resolve().parent.parent / "artifacts" / "ml")
)
URL_RE = re.compile(
    r"https?://[^\s<>'\"()]+|(?:bit\.ly|tinyurl\.com|t\.co)/[^\s<>'\"()]+",
    re.IGNORECASE,
)
TANGLISH_TERMS = {
    "unga", "pannunga", "pannu", "aachu", "irukku", "innikke",
    "ippo", "anupunga", "anuppunga", "pannirukeenga", "venum", "thevai",
    "kelambiduchu", "vandhudum", "paarunga", "confirm", "aayirukeenga",
}


def preprocess_text(text: str) -> str:
    """Normalize Unicode and whitespace without stripping Tamil or other scripts."""
    normalized = unicodedata.normalize("NFC", str(text))
    clean = "".join(
        char for char in normalized
        if char in "\n\t" or unicodedata.category(char)[0] != "C"
    )
    return " ".join(clean.lower().split())


def extract_urls(text: str) -> list[str]:
    return list(dict.fromkeys(url.rstrip(".,;:!?") for url in URL_RE.findall(str(text))))


def extract_url_features(text: str) -> dict:
    urls = extract_urls(text)
    parsed = []
    for url in urls:
        host = re.sub(r"^https?://", "", url, flags=re.IGNORECASE).split("/", 1)[0].split(":", 1)[0]
        parsed.append(
            {
                "url": url,
                "host": host.lower(),
                "length": len(url),
                "https": url.lower().startswith("https://"),
                "reserved_example_domain": host.lower().endswith(".example.test") or host.lower() == "example.test",
                "subdomain_depth": max(0, len(host.split(".")) - 2),
                "has_query": "?" in url,
            }
        )
    return {"count": len(urls), "urls": urls, "features": parsed}


def detect_language(text: str) -> str:
    if any("\u0b80" <= char <= "\u0bff" for char in text):
        return "Tamil"
    words = set(re.findall(r"[a-z]+", text.lower()))
    if len(words & TANGLISH_TERMS) >= 2:
        return "Tanglish"
    return "English"


def read_dataset(path: str | Path) -> list[dict]:
    with Path(path).open("r", newline="", encoding="utf-8-sig") as file:
        rows = list(csv.DictReader(file))
    validate_dataset(rows)
    return rows


def split_dataset(rows: Sequence[dict], seed: int = 42) -> dict[str, np.ndarray]:
    """Split by template group before any vectorizer is fitted (about 71/14/14)."""
    if len(rows) < 14:
        raise ValueError("At least 14 rows are required for grouped train/validation/test splits")
    groups = np.asarray([row.get("template_id") or row["message_id"] for row in rows])
    labels = np.asarray([row["label"].upper() for row in rows])
    if len(set(labels)) != 2:
        raise ValueError("Training data must contain both HAM and SPAM")
    folds = list(
        StratifiedGroupKFold(n_splits=7, shuffle=True, random_state=seed).split(
            np.zeros(len(rows)), labels, groups
        )
    )
    test_indices = folds[0][1]
    validation_indices = folds[1][1]
    train_indices = np.concatenate([fold[1] for fold in folds[2:]])
    train_groups = set(groups[train_indices])
    validation_groups = set(groups[validation_indices])
    test_groups = set(groups[test_indices])
    if train_groups & validation_groups or train_groups & test_groups or validation_groups & test_groups:
        raise ValueError("Template leakage detected between data partitions")
    return {"train": train_indices, "validation": validation_indices, "test": test_indices}


def _create_pipeline(seed: int) -> Pipeline:
    features = FeatureUnion(
        [
            (
                "word_tfidf",
                TfidfVectorizer(
                    preprocessor=preprocess_text,
                    lowercase=False,
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                ),
            ),
            (
                "character_tfidf",
                TfidfVectorizer(
                    preprocessor=preprocess_text,
                    lowercase=False,
                    analyzer="char",
                    ngram_range=(2, 5),
                    min_df=1,
                    sublinear_tf=True,
                ),
            ),
        ]
    )
    return Pipeline(
        [
            ("features", features),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=seed,
                    solver="liblinear",
                ),
            ),
        ]
    )


def _metrics(model: Pipeline, encoder: LabelEncoder, rows: Sequence[dict], indices: np.ndarray) -> dict:
    texts = [rows[index]["message"] for index in indices]
    actual_labels = np.asarray([rows[index]["label"].upper() for index in indices])
    actual = encoder.transform(actual_labels)
    predicted = model.predict(texts)
    labels = list(range(len(encoder.classes_)))
    matrix = confusion_matrix(actual, predicted, labels=labels)
    positive = int(np.where(encoder.classes_ == "SPAM")[0][0])
    negative = int(np.where(encoder.classes_ == "HAM")[0][0])
    tp = int(matrix[positive, positive])
    fn = int(matrix[positive, negative])
    fp = int(matrix[negative, positive])
    tn = int(matrix[negative, negative])
    precision, recall, f1, _ = precision_recall_fscore_support(
        actual, predicted, labels=[positive], average="binary", zero_division=0
    )
    return {
        "evaluation_set": "held_out_test" if len(indices) else "empty",
        "samples": int(len(indices)),
        "accuracy": float(accuracy_score(actual, predicted)),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "classification_report": classification_report(
            actual,
            predicted,
            labels=labels,
            target_names=list(encoder.classes_),
            output_dict=True,
            zero_division=0,
        ),
        "confusion_matrix": matrix.tolist(),
        "confusion_matrix_labels": list(encoder.classes_),
        "true_positive": tp,
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "false_negative_rate": fn / (fn + tp) if fn + tp else None,
    }


def save_confusion_matrix(metrics: dict, output_path: str | Path) -> None:
    labels = metrics["confusion_matrix_labels"]
    matrix = metrics["confusion_matrix"]
    cell = 150
    margin = 105
    image = Image.new("RGB", (margin + cell * len(labels) + 35, margin + cell * len(labels) + 55), "white")
    draw = ImageDraw.Draw(image)
    font = ImageFont.load_default()
    draw.text((20, 18), "Held-out test confusion matrix", fill="#1a2421", font=font)
    for row_index, label in enumerate(labels):
        draw.text((20, margin + row_index * cell + cell // 2), f"Actual {label}", fill="#1a2421", font=font)
        draw.text((margin + row_index * cell + cell // 2, 68), f"Pred {label}", fill="#1a2421", font=font)
        for column_index in range(len(labels)):
            value = int(matrix[row_index][column_index])
            intensity = min(220, 40 + value * 180 // max(1, max(map(max, matrix))))
            fill = (220 - intensity // 2, 240 - intensity // 4, 225 - intensity // 2) if row_index == column_index else (255, 226, 215)
            x0 = margin + column_index * cell
            y0 = margin + row_index * cell
            draw.rectangle((x0, y0, x0 + cell, y0 + cell), fill=fill, outline="#1c4d3e", width=2)
            draw.text((x0 + cell // 2 - 12, y0 + cell // 2 - 5), str(value), fill="#1a2421", font=font)
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    image.save(destination, format="PNG")


def invalidate_trained_artifacts(output_dir: str | Path) -> None:
    """Remove only outputs bound to the previously generated dataset."""
    directory = Path(output_dir)
    for filename in (
        "phishing_classifier.joblib",
        "training_config.json",
        "dataset_metadata.json",
        "metrics.json",
        "confusion_matrix.png",
    ):
        artifact = directory / filename
        if artifact.is_file():
            artifact.unlink()


def _dataset_metadata(rows: Sequence[dict], dataset_path: str | Path) -> dict:
    path = Path(dataset_path)
    return {
        **validate_dataset(rows),
        "path": str(path),
        "dataset_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "source": "synthetic_faker" if all(row["source"] == "synthetic_faker" for row in rows) else "mixed",
    }


def train_model(
    dataset_path: str | Path,
    output_dir: str | Path,
    seed: int = 42,
) -> dict:
    rows = read_dataset(dataset_path)
    splits = split_dataset(rows, seed)
    encoder = LabelEncoder().fit(["HAM", "SPAM"])
    train_indices = splits["train"]
    train_texts = [rows[index]["message"] for index in train_indices]
    train_labels = encoder.transform([rows[index]["label"].upper() for index in train_indices])
    model = _create_pipeline(seed)
    model.fit(train_texts, train_labels)

    version = f"phishguard-text-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    config = {
        "model_type": "TF-IDF word (1,2) + character (2,5) n-grams with LogisticRegression",
        "random_seed": seed,
        "split_strategy": "StratifiedGroupKFold; grouped by template_id; 5/7 train, 1/7 validation, 1/7 test",
        "class_weight": "balanced",
        "train_samples": int(len(splits["train"])),
        "validation_samples": int(len(splits["validation"])),
        "test_samples": int(len(splits["test"])),
        "vectorizer_fitted_on": "training partition only",
        "model_version": version,
    }
    bundle = {
        "pipeline": model,
        "label_encoder": encoder,
        "model_version": version,
        "training_config": config,
    }
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, destination / "phishing_classifier.joblib")

    validation_metrics = _metrics(model, encoder, rows, splits["validation"])
    validation_metrics["evaluation_set"] = "held_out_validation"
    test_metrics = _metrics(model, encoder, rows, splits["test"])
    test_metrics["evaluation_set"] = "held_out_test"
    metrics = {
        **test_metrics,
        "validation_metrics": validation_metrics,
        "dataset": _dataset_metadata(rows, dataset_path),
        "model_version": version,
        "note": "Metrics are from a grouped held-out synthetic test set; they are not production performance estimates.",
    }
    (destination / "training_config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    (destination / "dataset_metadata.json").write_text(
        json.dumps(metrics["dataset"], indent=2), encoding="utf-8"
    )
    (destination / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    save_confusion_matrix(test_metrics, destination / "confusion_matrix.png")
    return metrics


def evaluate_model(
    dataset_path: str | Path,
    output_dir: str | Path,
    model_path: str | Path | None = None,
) -> dict:
    destination = Path(output_dir)
    model_file = Path(model_path) if model_path else destination / "phishing_classifier.joblib"
    if not model_file.is_file():
        raise FileNotFoundError(f"Trained model not found: {model_file}")
    bundle = joblib.load(model_file)
    rows = read_dataset(dataset_path)
    seed = int(bundle["training_config"]["random_seed"])
    split = split_dataset(rows, seed)
    result = _metrics(bundle["pipeline"], bundle["label_encoder"], rows, split["test"])
    result.update(
        {
            "model_version": bundle["model_version"],
            "dataset": _dataset_metadata(rows, dataset_path),
            "note": "Metrics are from a grouped held-out synthetic test set; they are not production performance estimates.",
        }
    )
    (destination / "metrics.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    save_confusion_matrix(result, destination / "confusion_matrix.png")
    return result

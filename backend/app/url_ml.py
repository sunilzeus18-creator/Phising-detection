"""Optional tabular URL model. Training requires an operator-supplied labeled CSV."""

from __future__ import annotations

import csv
import hashlib
import json
import os
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline

from .url_analyzer import analyze_url_details

DEFAULT_URL_MODEL_PATH = (
    Path(os.getenv("PHISHGUARD_URL_ML_DIR", Path(__file__).resolve().parent.parent / "artifacts" / "url_ml"))
    / "url_classifier.joblib"
)
_MODEL_CACHE: dict[str, tuple[float, dict]] = {}
_PHISHING_LABELS = {"phishing", "malicious", "spam", "1"}
_LEGITIMATE_LABELS = {"legitimate", "benign", "ham", "0"}


def extract_tabular_url_features(url: str) -> dict[str, float]:
    analysis = analyze_url_details(url)
    structure = analysis.get("structure", {})
    brand = analysis.get("brand_match", {})
    similarity = brand.get("similarity") or {}
    return {
        "url_length": float(structure.get("url_length", 0)),
        "domain_length": float(structure.get("domain_length", 0)),
        "registered_domain_length": float(structure.get("registered_domain_length", 0)),
        "subdomain_count": float(structure.get("subdomain_count", 0)),
        "dot_count": float(structure.get("dot_count", 0)),
        "hyphen_count": float(structure.get("hyphen_count", 0)),
        "has_at_symbol": float(bool(structure.get("has_at_symbol"))),
        "is_ip_address": float(bool(structure.get("is_ip_address"))),
        "is_nonstandard_port": float(bool(structure.get("is_nonstandard_port"))),
        "path_length": float(structure.get("path_length", 0)),
        "query_parameter_count": float(structure.get("query_parameter_count", 0)),
        "has_fragment": float(bool(structure.get("has_fragment"))),
        "percent_encoded_count": float(structure.get("percent_encoded_count", 0)),
        "contains_unicode_hostname": float(bool(structure.get("contains_unicode_hostname"))),
        "contains_credentials": float(bool(structure.get("contains_credentials"))),
        "uses_https": float(bool(structure.get("uses_https"))),
        "uses_shortener": float(bool(structure.get("uses_shortener"))),
        "nested_redirect_parameter_count": float(structure.get("nested_redirect_parameter_count", 0)),
        "has_punycode": float(bool(analysis.get("idn", {}).get("has_punycode"))),
        "has_mixed_scripts": float(bool(analysis.get("idn", {}).get("mixed_scripts"))),
        "has_confusables": float(bool(analysis.get("idn", {}).get("confusable_characters"))),
        "has_brand_mismatch": float(brand.get("status") in {"brand_in_unrelated_domain", "possible_lookalike"}),
        "brand_similarity": float(similarity.get("similarity", 0.0)),
        "structural_signal_count": float(len(analysis.get("signals", []))),
    }


def _read_labeled_dataset(path: str | Path) -> tuple[list[str], np.ndarray, np.ndarray]:
    with Path(path).open("r", newline="", encoding="utf-8-sig") as file:
        rows = list(csv.DictReader(file))
    if not rows:
        raise ValueError("URL training CSV is empty")
    if not {"url", "label"} <= set(rows[0]):
        raise ValueError("CSV must contain 'url' and 'label' columns")
    urls, labels, groups = [], [], []
    for row_number, row in enumerate(rows, start=2):
        url = (row.get("url") or "").strip()
        label = (row.get("label") or "").strip().casefold()
        if not url or not label:
            raise ValueError(f"CSV row {row_number} has a missing URL or label")
        if label in _PHISHING_LABELS:
            normalized_label = "PHISHING"
        elif label in _LEGITIMATE_LABELS:
            normalized_label = "LEGITIMATE"
        else:
            raise ValueError(f"CSV row {row_number} has an unsupported label")
        analysis = analyze_url_details(url)
        if not analysis["valid"] or not analysis.get("idn", {}).get("idna_valid", True):
            raise ValueError(f"CSV row {row_number} contains an invalid URL")
        urls.append(url)
        labels.append(normalized_label)
        groups.append(analysis["registered_domain"])
    if set(labels) != {"PHISHING", "LEGITIMATE"}:
        raise ValueError("Training CSV must contain both PHISHING and LEGITIMATE labels")
    if len(set(groups)) < 10:
        raise ValueError("At least ten distinct registered domains are required for grouped evaluation")
    return urls, np.asarray(labels), np.asarray(groups)


def _build_pipeline(seed: int) -> Pipeline:
    return Pipeline(
        [
            ("features", DictVectorizer(sparse=True)),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=300,
                    min_samples_leaf=2,
                    class_weight="balanced_subsample",
                    random_state=seed,
                    n_jobs=1,
                ),
            ),
        ]
    )


def _calculate_metrics(model: Pipeline, urls: list[str], labels: np.ndarray, indices: np.ndarray) -> dict:
    predicted = model.predict([extract_tabular_url_features(urls[index]) for index in indices])
    actual = labels[indices]
    matrix = confusion_matrix(actual, predicted, labels=["LEGITIMATE", "PHISHING"])
    tn, fp, fn, tp = (int(matrix[0, 0]), int(matrix[0, 1]), int(matrix[1, 0]), int(matrix[1, 1]))
    precision, recall, f1, _ = precision_recall_fscore_support(
        actual,
        predicted,
        labels=["PHISHING"],
        average="binary",
        pos_label="PHISHING",
        zero_division=0,
    )
    return {
        "evaluation_set": "held_out_domain_group_test",
        "samples": int(len(indices)),
        "accuracy": float(accuracy_score(actual, predicted)),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "classification_report": classification_report(
            actual,
            predicted,
            labels=["LEGITIMATE", "PHISHING"],
            output_dict=True,
            zero_division=0,
        ),
        "confusion_matrix": matrix.tolist(),
        "confusion_matrix_labels": ["LEGITIMATE", "PHISHING"],
        "true_positive": tp,
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "false_negative_rate": fn / (fn + tp) if fn + tp else None,
    }


def train_url_model(dataset_path: str | Path, output_dir: str | Path, seed: int = 42) -> dict:
    urls, labels, groups = _read_labeled_dataset(dataset_path)
    group_splitter = GroupShuffleSplit(n_splits=50, test_size=0.2, random_state=seed)
    split_indices = None
    for train_validation, test_indices in group_splitter.split(urls, labels, groups):
        if set(labels[train_validation]) != {"PHISHING", "LEGITIMATE"} or set(labels[test_indices]) != {"PHISHING", "LEGITIMATE"}:
            continue
        validation_splitter = GroupShuffleSplit(
            n_splits=50,
            test_size=0.25,
            random_state=seed + 1,
        )
        for train_relative, validation_relative in validation_splitter.split(
            train_validation,
            labels[train_validation],
            groups[train_validation],
        ):
            train_indices = train_validation[train_relative]
            validation_indices = train_validation[validation_relative]
            if (
                set(labels[train_indices]) == {"PHISHING", "LEGITIMATE"}
                and set(labels[validation_indices]) == {"PHISHING", "LEGITIMATE"}
            ):
                split_indices = train_indices, validation_indices, test_indices
                break
        if split_indices:
            break
    if split_indices is None:
        raise ValueError("Could not create train, validation, and test partitions with both labels by registered domain")
    train_indices, validation_indices, test_indices = split_indices

    model = _build_pipeline(seed)
    train_features = [extract_tabular_url_features(urls[index]) for index in train_indices]
    model.fit(train_features, labels[train_indices])
    validation_metrics = _calculate_metrics(model, urls, labels, validation_indices)
    metrics = _calculate_metrics(model, urls, labels, test_indices)
    dataset_file = Path(dataset_path)
    dataset_digest_full = hashlib.sha256(dataset_file.read_bytes()).hexdigest()
    dataset_digest = dataset_digest_full[:12]
    version = f"phishguard-url-{dataset_digest}"
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    bundle = {
        "pipeline": model,
        "model_version": version,
        "training_config": {
            "model_type": "DictVectorizer + class-balanced RandomForestClassifier",
            "seed": seed,
            "split_strategy": "GroupShuffleSplit grouped by registered_domain",
            "train_samples": int(len(train_indices)),
            "validation_samples": int(len(validation_indices)),
            "test_samples": int(len(test_indices)),
            "dataset_sha256": dataset_digest_full,
            "vectorizer_fitted_on": "training partition only",
        },
    }
    joblib.dump(bundle, output / "url_classifier.joblib")
    result = {
        **metrics,
        "validation_metrics": validation_metrics,
        "model_version": version,
        "training_config": bundle["training_config"],
        "note": "Evaluation uses the grouped held-out domain test set. Metrics are not production estimates unless the supplied data is representative and independently labeled.",
    }
    (output / "url_metrics.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (output / "training_config.json").write_text(
        json.dumps(bundle["training_config"], indent=2),
        encoding="utf-8",
    )
    (output / "dataset_metadata.json").write_text(
        json.dumps(
            {
                "source": "operator-supplied labeled CSV",
                "dataset_sha256": dataset_digest_full,
                "rows": len(urls),
                "unique_registered_domains": len(set(groups)),
                "labels": {
                    label: int(sum(value == label for value in labels))
                    for label in sorted(set(labels))
                },
                "test_evaluation": "held-out registered-domain group split",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return result


def predict_url(url: str, model_path: str | Path | None = None) -> dict:
    model_file = Path(model_path or os.getenv("PHISHGUARD_URL_MODEL_PATH", DEFAULT_URL_MODEL_PATH)).resolve()
    if not model_file.is_file():
        return {
            "available": False,
            "predicted_label": None,
            "class_probabilities": {},
            "confidence": None,
            "model_version": None,
            "note": "No operator-trained URL classifier is installed; no ML result was inferred.",
        }
    modified = model_file.stat().st_mtime
    cached = _MODEL_CACHE.get(str(model_file))
    if cached and cached[0] == modified:
        bundle = cached[1]
    else:
        bundle = joblib.load(model_file)
        if not isinstance(bundle, dict) or not {"pipeline", "model_version"} <= bundle.keys():
            raise ValueError("Invalid PhishGuard URL model bundle")
        _MODEL_CACHE[str(model_file)] = (modified, bundle)
    features = extract_tabular_url_features(url)
    probabilities = bundle["pipeline"].predict_proba([features])[0]
    classes = bundle["pipeline"].named_steps["classifier"].classes_
    class_probabilities = {str(label): float(probability) for label, probability in zip(classes, probabilities)}
    label = max(class_probabilities, key=class_probabilities.get)
    return {
        "available": True,
        "predicted_label": label,
        "class_probabilities": class_probabilities,
        "confidence": class_probabilities[label],
        "model_version": bundle["model_version"],
        "note": "Model confidence is not calibrated and is not proof of legitimacy or maliciousness.",
    }

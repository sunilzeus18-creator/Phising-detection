import csv

import pytest

from app.dataset_generator import deduplicate_messages, generate_dataset, validate_dataset
from app.fusion import fuse
from app.ml_pipeline import detect_language, extract_url_features, preprocess_text, split_dataset, train_model
from app.message_analyzer import analyze_eml
from app.predictor import predict_message


def test_generator_is_balanced_unique_and_preserves_languages(tmp_path):
    dataset = tmp_path / "messages.csv"
    metadata = generate_dataset(dataset, count=180, seed=13)

    assert metadata["row_count"] == 180
    assert metadata["label_distribution"] == {"SPAM": 90, "HAM": 90}
    assert metadata["duplicate_messages"] == 0
    with dataset.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))
    assert {row["language"] for row in rows} == {"English", "Tamil", "Tanglish"}
    assert any("வங்கி" in row["message"] for row in rows)
    assert "வங்கி" in preprocess_text("வங்கி அறிவிப்பு")
    assert metadata["dataset_sha256"] == generate_dataset(tmp_path / "repeat.csv", count=180, seed=13)["dataset_sha256"]
    assert detect_language("Unga bank KYC update pending; innikke verify pannunga") == "Tanglish"
    assert all(
        feature["reserved_example_domain"]
        for row in rows
        for feature in extract_url_features(row["message"])["features"]
    )


def test_duplicate_messages_are_detected_and_can_be_removed():
    rows = [
        {"message": "Tamil வங்கி", "message_id": "one"},
        {"message": "  TAMIL வங்கி  ", "message_id": "two"},
    ]
    unique, duplicate_count = deduplicate_messages(rows)

    assert len(unique) == 1
    assert duplicate_count == 1
    with pytest.raises(ValueError, match="duplicate messages"):
        validate_dataset(
            [
                {"message_id": "one", "message": "same", "language": "English", "category": "x", "label": "HAM", "source": "test"},
                {"message_id": "two", "message": " same ", "language": "English", "category": "x", "label": "SPAM", "source": "test"},
            ]
        )


def test_missing_dataset_values_are_rejected():
    with pytest.raises(ValueError, match="missing required values"):
        validate_dataset(
            [
                {"message_id": "one", "message": "", "language": "English", "category": "x", "label": "HAM", "source": "test"},
                {"message_id": "two", "message": "valid", "language": "English", "category": "x", "label": "SPAM", "source": "test"},
            ]
        )


def test_url_features_extract_full_urls_and_known_shorteners():
    features = extract_url_features("See https://example.test/a and bit.ly/claim.")

    assert features["urls"] == ["https://example.test/a", "bit.ly/claim"]
    assert features["features"][0]["reserved_example_domain"] is True
    assert features["features"][1]["host"] == "bit.ly"


def test_eml_text_is_only_exposed_when_explicitly_requested():
    raw = "Subject: KYC update\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nவங்கி அறிவிப்பு".encode()

    assert "message_text" not in analyze_eml(raw)
    assert "வங்கி அறிவிப்பு" in analyze_eml(raw, include_text=True)["message_text"]


def test_template_groups_do_not_cross_splits(tmp_path):
    dataset = tmp_path / "messages.csv"
    generate_dataset(dataset, count=210, seed=21)
    with dataset.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))

    splits = split_dataset(rows, seed=42)
    groups = {
        partition: {rows[index]["template_id"] for index in indices}
        for partition, indices in splits.items()
    }
    assert not groups["train"] & groups["validation"]
    assert not groups["train"] & groups["test"]
    assert not groups["validation"] & groups["test"]


def test_training_persists_model_and_predicts(tmp_path):
    dataset = tmp_path / "messages.csv"
    output = tmp_path / "model"
    generate_dataset(dataset, count=210, seed=27)
    metrics = train_model(dataset, output, seed=19)

    assert (output / "phishing_classifier.joblib").is_file()
    assert (output / "training_config.json").is_file()
    assert (output / "dataset_metadata.json").is_file()
    assert (output / "metrics.json").is_file()
    assert (output / "confusion_matrix.png").is_file()
    assert metrics["evaluation_set"] == "held_out_test"
    assert metrics["samples"] == metrics["true_positive"] + metrics["false_negative"] + metrics["true_negative"] + metrics["false_positive"]
    assert 0 <= metrics["accuracy"] <= 1
    assert metrics["false_positive_rate"] is not None
    assert metrics["false_negative_rate"] is not None

    prediction = predict_message(
        "Urgent: your bank KYC is suspended. Verify your OTP at https://secure.example.test/verify",
        output / "phishing_classifier.joblib",
    )
    assert prediction["available"] is True
    assert prediction["predicted_label"] in {"SPAM", "HAM"}
    assert abs(sum(prediction["class_probabilities"].values()) - 1) < 1e-8
    assert prediction["model_version"] == metrics["model_version"]


def test_prediction_without_model_is_explicit(tmp_path):
    prediction = predict_message("வங்கி அறிவிப்பு", tmp_path / "missing.joblib")

    assert prediction["available"] is False
    assert prediction["predicted_label"] is None
    assert prediction["detected_language"] == "Tamil"


def test_fusion_uses_maximum_signal_without_double_counting():
    assert fuse([], ml_spam_probability=0.5)["risk_score"] == 0
    combined = fuse([{"label": "KYC request", "points": 20}], ml_spam_probability=0.8)
    assert combined["risk_score"] == 60
    assert combined["heuristic_risk_score"] == 20
    assert combined["ml_risk_score"] == 60

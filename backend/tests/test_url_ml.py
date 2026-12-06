import csv

import pytest

from app.url_ml import predict_url, train_url_model


def _write_dataset(path):
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=["url", "label"])
        writer.writeheader()
        for index in range(10):
            for label, prefix in (("LEGITIMATE", "shop"), ("PHISHING", "verify")):
                domain = f"{prefix}{index:02}.test"
                for page in ("home", "account", "help"):
                    writer.writerow(
                        {
                            "url": f"https://{domain}/{page}",
                            "label": label,
                        }
                    )


def test_url_model_training_persistence_and_grouped_evaluation(tmp_path):
    dataset = tmp_path / "urls.csv"
    output = tmp_path / "model"
    _write_dataset(dataset)

    metrics = train_url_model(dataset, output, seed=7)
    prediction = predict_url("https://verify01.test/login", output / "url_classifier.joblib")

    assert metrics["evaluation_set"] == "held_out_domain_group_test"
    assert metrics["validation_metrics"]["evaluation_set"] == "held_out_domain_group_test"
    assert metrics["training_config"]["vectorizer_fitted_on"] == "training partition only"
    assert (output / "url_classifier.joblib").is_file()
    assert (output / "training_config.json").is_file()
    assert (output / "dataset_metadata.json").is_file()
    assert (output / "url_metrics.json").is_file()
    assert prediction["available"] is True
    assert set(prediction["class_probabilities"]) == {"LEGITIMATE", "PHISHING"}


def test_url_model_rejects_missing_columns_and_invalid_idna(tmp_path):
    missing_columns = tmp_path / "bad.csv"
    missing_columns.write_text("address,label\nhttps://example.test,LEGITIMATE\n", encoding="utf-8")
    with pytest.raises(ValueError, match="url.*label"):
        train_url_model(missing_columns, tmp_path / "output")

    invalid_idna = tmp_path / "invalid.csv"
    invalid_idna.write_text(
        "url,label\nhttps://example" + chr(0x202E) + ".test,LEGITIMATE\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="invalid URL"):
        train_url_model(invalid_idna, tmp_path / "output")


def test_url_prediction_missing_model_is_explicit(tmp_path):
    result = predict_url("https://example.test", tmp_path / "missing.joblib")

    assert result["available"] is False
    assert result["predicted_label"] is None

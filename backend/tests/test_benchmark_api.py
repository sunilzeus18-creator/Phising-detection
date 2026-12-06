import csv

from fastapi.testclient import TestClient

from app import benchmark_dataset, main, url_benchmark_dataset
from app.auth import CurrentUser


def _write_dataset(path):
    rows = [
        {
            "text": "ordinary meeting update",
            "label": "0",
            "phishing_type": "legitimate",
            "severity": "low",
            "confidence": "0.95",
        },
        {
            "text": "urgent credential request",
            "label": "1",
            "phishing_type": "credential_harvesting",
            "severity": "high",
            "confidence": "0.91",
        },
        {
            "text": "second ordinary message",
            "label": "0",
            "phishing_type": "legitimate",
            "severity": "low",
            "confidence": "0.88",
        },
    ]
    with path.open("w", newline="", encoding="utf-8") as dataset:
        writer = csv.DictWriter(dataset, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def _write_url_dataset(path):
    rows = [
        {"url": "www.genuine.example", "status": "1"},
        {"url": "https://safe.example/path", "status": "1"},
        {"url": "login-fake.example", "status": "0"},
        {"url": "https://spoof.example/sign-in", "status": "0"},
    ]
    with path.open("w", newline="", encoding="utf-8") as dataset:
        writer = csv.DictWriter(dataset, fieldnames=("url", "status"))
        writer.writeheader()
        writer.writerows(rows)


def _url_dataset_unavailable():
    raise main.UrlDatasetUnavailableError("URL benchmark dataset is unavailable.")


def _qr_dataset_unavailable():
    raise main.QrDatasetUnavailableError("QR benchmark dataset is unavailable.")


def _domain_dataset_unavailable():
    raise main.DomainDatasetUnavailableError("Domain benchmark dataset is unavailable.")


def _email_dataset_unavailable():
    raise main.EmailDatasetUnavailableError("Email benchmark dataset is unavailable.")


def _authorized_client(monkeypatch, path):
    benchmark_dataset._cached_signature = None
    benchmark_dataset._cached_records = None
    monkeypatch.setattr(benchmark_dataset, "dataset_path", lambda: path)
    monkeypatch.setattr(main, "load_url_dataset", _url_dataset_unavailable)
    monkeypatch.setattr(main, "load_qr_dataset", _qr_dataset_unavailable)
    monkeypatch.setattr(main, "load_domain_dataset", _domain_dataset_unavailable)
    monkeypatch.setattr(main, "load_email_dataset", _email_dataset_unavailable)
    user = CurrentUser("user-id", "user@example.test", "user", "token", 0)
    monkeypatch.setitem(main.app.dependency_overrides, main._user, lambda: user)
    return TestClient(main.app)


def test_sample_api_filters_by_csv_label_and_returns_next_record(tmp_path, monkeypatch):
    dataset_path = tmp_path / "phishing_legit_dataset_KD_10000.csv"
    _write_dataset(dataset_path)
    client = _authorized_client(monkeypatch, dataset_path)

    genuine = client.get("/api/benchmark/sample", params={"modality": "messages", "label": "genuine"})
    untrusted = client.get("/api/benchmark/sample", params={"modality": "messages", "label": "untrusted"})
    next_genuine = client.get(
        "/api/benchmark/sample",
        params={"modality": "messages", "label": "genuine", "exclude_ids": genuine.json()["id"]},
    )

    assert genuine.status_code == 200
    assert genuine.json()["label"] == 0
    assert genuine.json()["ground_truth"] == "genuine"
    assert genuine.json()["source_dataset"] == dataset_path.name
    assert untrusted.status_code == 200
    assert untrusted.json()["label"] == 1
    assert untrusted.json()["ground_truth"] == "untrusted"
    assert untrusted.json()["phishing_type"] == "credential_harvesting"
    assert next_genuine.status_code == 200
    assert next_genuine.json()["id"] != genuine.json()["id"]


def test_modalities_and_counts_report_only_real_message_dataset(tmp_path, monkeypatch):
    dataset_path = tmp_path / "messages.csv"
    _write_dataset(dataset_path)
    client = _authorized_client(monkeypatch, dataset_path)

    modalities = client.get("/api/benchmark/modalities")
    counts = client.get("/api/benchmark/counts")

    configured = {item["modality"]: item["configured"] for item in modalities.json()["modalities"]}
    assert configured["messages"] is True
    assert "websites" not in configured
    assert set(configured) == {"messages", "domains", "urls", "emails", "logos", "qr_codes"}
    assert sum(configured.values()) == 1
    assert counts.json()["modalities"] == {"messages": {"genuine": 2, "untrusted": 1}}


def test_message_samples_auto_pair_with_matching_eml_and_classify_cleanly(tmp_path, monkeypatch):
    dataset_path = tmp_path / "messages.csv"
    _write_dataset(dataset_path)
    client = _authorized_client(monkeypatch, dataset_path)
    monkeypatch.setattr(main, "load_email_dataset", benchmark_dataset.load_email_dataset)
    monkeypatch.setattr(main, "run_message_prediction", lambda _t: {"available": False, "predicted_label": None, "class_probabilities": {}, "confidence": None, "suspicious_phrases": [], "detected_language": "en", "urls": [], "model_version": None, "confidence_note": "none"})
    monkeypatch.setattr(main, "_save", lambda result, _u: {**result, "id": "scan-pair-1"})

    gen = client.get("/api/benchmark/sample", params={"modality": "messages", "label": "genuine"}).json()
    fake = client.get("/api/benchmark/sample", params={"modality": "messages", "label": "untrusted"}).json()
    assert gen["email_attachment"]["ground_truth"] == "genuine"
    assert gen["email_attachment"]["authentication_status"] == "pass"
    assert fake["email_attachment"]["ground_truth"] == "fake"
    assert fake["email_attachment"]["authentication_status"] == "fail"

    gen_scan = client.post(
        "/api/v1/scan/multimodal",
        data={"text": gen["text"]},
        files={"email_file": (gen["email_attachment"]["filename"], gen["email_attachment"]["eml_content"].encode("utf-8"), "message/rfc822")},
    )
    assert gen_scan.status_code == 200
    assert gen_scan.json()["verdict"] == "SAFE"

    fake_scan = client.post(
        "/api/v1/scan/multimodal",
        data={"text": fake["text"]},
        files={"email_file": (fake["email_attachment"]["filename"], fake["email_attachment"]["eml_content"].encode("utf-8"), "message/rfc822")},
    )
    assert fake_scan.status_code == 200
    assert fake_scan.json()["verdict"] == "PHISHING"

    # Websites scope is rejected
    websites_eval = client.post("/api/benchmark/evaluate", json={"scope": "websites"})
    assert websites_eval.status_code == 422

    email_eval = client.post("/api/benchmark/evaluate", json={"scope": "emails"})
    assert email_eval.status_code == 200
    assert email_eval.json()["per_modality"]["emails"]["configured"] is True
    assert email_eval.json()["accuracy"] == 1.0

    grouped_eval = client.post("/api/benchmark/evaluate", json={"scope": "messages_emails"})
    assert grouped_eval.status_code == 200
    assert grouped_eval.json()["per_modality"]["messages"]["configured"] is True
    assert grouped_eval.json()["per_modality"]["emails"]["configured"] is True


def test_unavailable_dataset_and_modality_return_clear_errors(tmp_path, monkeypatch):
    missing_dataset = tmp_path / "missing.csv"
    client = _authorized_client(monkeypatch, missing_dataset)

    unavailable = client.get("/api/benchmark/counts")
    unsupported = client.get(
        "/api/benchmark/sample",
        params={"modality": "domains", "label": "genuine"},
    )

    assert unavailable.status_code == 503
    assert "PHISHGUARD_BENCHMARK_CSV" in unavailable.json()["detail"]
    assert unsupported.status_code == 409
    assert "dataset is not configured" in unsupported.json()["detail"]


def test_benchmark_metrics_use_independent_classifier_predictions(tmp_path, monkeypatch):
    dataset_path = tmp_path / "messages.csv"
    _write_dataset(dataset_path)
    client = _authorized_client(monkeypatch, dataset_path)

    def predict(text):
        prediction = "SPAM" if "credential" in text else "HAM"
        return {"available": True, "predicted_label": prediction}

    monkeypatch.setattr(
        main,
        "run_message_batch_prediction",
        lambda texts: [predict(text)["predicted_label"] for text in texts],
    )
    response = client.post("/api/benchmark/evaluate", json={"scope": "all_available_modalities"})

    assert response.status_code == 200
    metrics = response.json()
    assert metrics["total_samples"] == 3
    assert metrics["correct_predictions"] == 3
    assert metrics["true_positives"] == 1
    assert metrics["true_negatives"] == 2
    assert metrics["false_positives"] == 0
    assert metrics["false_negatives"] == 0
    assert metrics["confusion_matrix"]["values"] == [[2, 0], [0, 1]]


def test_benchmark_metrics_are_unavailable_without_a_trained_model(tmp_path, monkeypatch):
    dataset_path = tmp_path / "messages.csv"
    _write_dataset(dataset_path)
    client = _authorized_client(monkeypatch, dataset_path)
    monkeypatch.setattr(main, "run_message_batch_prediction", lambda texts: None)

    response = client.post("/api/benchmark/evaluate", json={"scope": "messages"})

    assert response.status_code == 409
    assert "trained PhishGuard" in response.json()["detail"]


def test_url_sample_api_filters_labels_normalizes_and_excludes_used_samples(tmp_path, monkeypatch):
    message_path = tmp_path / "messages.csv"
    url_path = tmp_path / "new_data_urls.csv"
    _write_dataset(message_path)
    _write_url_dataset(url_path)
    client = _authorized_client(monkeypatch, message_path)

    url_benchmark_dataset._cached_signature = None
    url_benchmark_dataset._cached_dataset = None
    monkeypatch.setattr(url_benchmark_dataset, "dataset_path", lambda: url_path)
    monkeypatch.setattr(main, "load_url_dataset", url_benchmark_dataset.load_url_dataset)

    genuine = client.get("/api/samples/next", params={"modality": "url", "label": "genuine"})
    fake = client.get("/api/samples/next", params={"modality": "urls", "label": "fake"})
    next_genuine = client.get(
        "/api/samples/next",
        params={
            "modality": "url",
            "label": "genuine",
            "exclude_ids": genuine.json()["id"],
        },
    )

    assert genuine.status_code == 200
    assert genuine.json()["ground_truth"] == "genuine"
    assert genuine.json()["status"] == 1
    assert genuine.json()["url"].startswith("https://")
    assert genuine.json()["original_url"] == "www.genuine.example"
    assert fake.status_code == 200
    assert fake.json()["ground_truth"] == "fake"
    assert fake.json()["status"] == 0
    assert next_genuine.status_code == 200
    assert next_genuine.json()["id"] != genuine.json()["id"]


def test_url_dataset_counts_and_modality_availability_are_actual(tmp_path, monkeypatch):
    message_path = tmp_path / "messages.csv"
    url_path = tmp_path / "new_data_urls.csv"
    _write_dataset(message_path)
    _write_url_dataset(url_path)
    client = _authorized_client(monkeypatch, message_path)

    url_benchmark_dataset._cached_signature = None
    url_benchmark_dataset._cached_dataset = None
    monkeypatch.setattr(url_benchmark_dataset, "dataset_path", lambda: url_path)
    monkeypatch.setattr(main, "load_url_dataset", url_benchmark_dataset.load_url_dataset)

    modalities = client.get("/api/benchmark/modalities")
    counts = client.get("/api/benchmark/counts")

    configured = {item["modality"]: item["configured"] for item in modalities.json()["modalities"]}
    assert configured["urls"] is True
    assert counts.json()["modalities"]["urls"] == {
        "genuine": 2,
        "fake": 2,
        "sampled_genuine": 2,
        "sampled_fake": 2,
        "invalid_rows": 0,
        "unknown_label_rows": 0,
    }

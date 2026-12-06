from fastapi.testclient import TestClient

from app import main
from app.auth import CurrentUser
from app import predictor


def test_ml_api_auth_generation_validation_and_missing_model(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "ARTIFACT_DIR", tmp_path / "artifacts")
    monkeypatch.setattr(predictor, "DEFAULT_MODEL_PATH", tmp_path / "missing.joblib")
    monkeypatch.delenv("PHISHGUARD_MODEL_PATH", raising=False)
    client = TestClient(main.app)

    denied = client.post("/api/v1/ml/generate-dataset", json={"count": 1000, "seed": 1})
    assert denied.status_code == 401

    admin = CurrentUser("admin-id", "admin@example.test", "admin", "token", 0)
    user = CurrentUser("user-id", "user@example.test", "user", "token", 0)
    monkeypatch.setitem(main.app.dependency_overrides, main._admin, lambda: admin)
    monkeypatch.setitem(main.app.dependency_overrides, main._user, lambda: user)
    generated = client.post("/api/v1/ml/generate-dataset", json={"count": 1000, "seed": 1})
    assert generated.status_code == 200
    assert generated.json()["row_count"] == 1000

    invalid_size = client.post("/api/v1/ml/generate-dataset", json={"count": 999, "seed": 1})
    assert invalid_size.status_code == 422
    empty_message = client.post("/api/v1/ml/predict", json={"text": "   "})
    assert empty_message.status_code == 422
    missing_model_evaluation = client.post("/api/v1/ml/evaluate")
    assert missing_model_evaluation.status_code == 409
    unavailable_model = client.post("/api/v1/ml/predict", json={"text": "Hello there"})
    assert unavailable_model.status_code == 200
    assert unavailable_model.json()["available"] is False
    assert client.get("/api/v1/ml/metrics").status_code == 200


def test_message_scan_keeps_ml_attribution_separate(monkeypatch):
    prediction = {
        "available": True,
        "predicted_label": "SPAM",
        "class_probabilities": {"HAM": 0.1, "SPAM": 0.9},
        "confidence": 0.9,
    }
    monkeypatch.setattr(main, "run_message_prediction", lambda text: prediction)
    monkeypatch.setattr(main, "_save", lambda result, user: result)
    user = CurrentUser("user-id", "user@example.test", "user", "token", 0)
    monkeypatch.setitem(main.app.dependency_overrides, main._user, lambda: user)
    response = TestClient(main.app).post("/api/v1/scan/message", json={"text": "Urgent bank KYC message"})

    assert response.status_code == 200
    result = response.json()
    assert result["signals"] == [
        {"label": "Fake bank KYC", "points": 20},
        {"label": "Urgency language", "points": 10},
    ]
    assert result["ml_attribution"] == prediction
    assert result["heuristic_risk_score"] == 30
    assert result["ml_risk_score"] == 80
    assert result["risk_score"] == 80


def test_whitespace_message_keeps_legacy_unverified_behavior():
    result = main._fuse_message([], [], "   ")

    assert result["verdict"] == "UNVERIFIED"
    assert "ml_attribution" not in result


def test_admin_metrics_and_confusion_matrix_responses(tmp_path, monkeypatch):
    artifact_dir = tmp_path / "artifacts"
    artifact_dir.mkdir()
    (artifact_dir / "metrics.json").write_text('{"accuracy": 0.75}', encoding="utf-8")
    (artifact_dir / "confusion_matrix.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    monkeypatch.setattr(main, "ARTIFACT_DIR", artifact_dir)
    admin = CurrentUser("admin-id", "admin@example.test", "admin", "token", 0)
    monkeypatch.setitem(main.app.dependency_overrides, main._admin, lambda: admin)
    client = TestClient(main.app)

    metrics = client.get("/api/v1/ml/metrics")
    matrix = client.get("/api/v1/ml/confusion-matrix")

    assert metrics.status_code == 200
    assert metrics.json()["accuracy"] == 0.75
    assert matrix.status_code == 200
    assert matrix.headers["content-type"] == "image/png"

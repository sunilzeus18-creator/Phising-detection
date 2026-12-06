from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import main
from app.auth import CurrentUser
from app.storage import Base
from app.url_analyzer import DEFAULT_BRAND_RECORDS


def _unavailable_model(_url):
    return {
        "available": False,
        "predicted_label": None,
        "class_probabilities": {},
        "confidence": None,
        "model_version": None,
        "note": "No operator-trained URL classifier is installed.",
    }


def test_url_scan_and_domain_endpoints_are_authenticated_and_passive(monkeypatch):
    user = CurrentUser("user-id", "user@example.test", "user", "token", 0)
    monkeypatch.setitem(main.app.dependency_overrides, main._user, lambda: user)
    monkeypatch.setattr(main, "_effective_brand_records", lambda: DEFAULT_BRAND_RECORDS)
    monkeypatch.setattr(main, "predict_url", _unavailable_model)
    monkeypatch.setattr(main, "_save", lambda result, _user: {**result, "id": "scan-id"})
    client = TestClient(main.app)

    scan = client.post(
        "/api/v1/scan/url",
        json={"url": "https://paypal.com.security-check.example.test/login"},
    )
    saved = scan.json()
    monkeypatch.setattr(main, "get_scan", lambda _scan_id, _user_id: saved)
    detail = client.get("/api/v1/url-analysis/scan-id")
    intelligence = client.get("/api/v1/domain/intelligence/example.test")
    threat_intel = client.get("/api/v1/threat-intel/example.test")

    assert scan.status_code == 200
    result = scan.json()
    assert result["url_analysis"]["registered_domain"] == "example.test"
    assert result["url_analysis"]["active_checks"]["dns"]["status"] == "not_checked"
    assert result["url_model"]["available"] is False
    assert detail.status_code == 200
    assert detail.json()["registered_domain"] == "example.test"
    assert intelligence.status_code == 200
    assert intelligence.json()["live_intelligence"]["rdap"]["status"] == "not_checked"
    assert threat_intel.json()["status"] == "not_configured"
    assert "not mean clean" in threat_intel.json()["note"]


def test_url_scan_rejects_malformed_request_and_unauthenticated_access(monkeypatch):
    client = TestClient(main.app)
    denied = client.post("/api/v1/scan/url", json={"url": "https://example.test"})
    assert denied.status_code == 401

    user = CurrentUser("user-id", "user@example.test", "user", "token", 0)
    monkeypatch.setitem(main.app.dependency_overrides, main._user, lambda: user)
    invalid_payload = client.post("/api/v1/scan/url", json={"url": "x"})
    invalid_domain = client.get("/api/v1/domain/intelligence/not a domain")

    assert invalid_payload.status_code == 422
    assert invalid_domain.status_code in {404, 422}


def test_admin_can_manage_official_domain_records(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'brands.db'}")
    Base.metadata.create_all(engine)
    test_session = sessionmaker(bind=engine, expire_on_commit=False)
    admin = CurrentUser("admin-id", "admin@example.test", "admin", "token", 0)
    monkeypatch.setattr(main, "Session", test_session)
    monkeypatch.setitem(main.app.dependency_overrides, main._admin, lambda: admin)
    client = TestClient(main.app)

    created = client.put(
        "/api/v1/admin/official-domains/example-brand",
        json={
            "brand": "Example Brand",
            "official_domain": "example.test",
            "category": "other",
            "source": "Operator-configured reference",
        },
    )
    records = client.get("/api/v1/admin/official-domains")
    removed = client.delete("/api/v1/admin/official-domains/example-brand")
    records_after = client.get("/api/v1/admin/official-domains")

    assert created.status_code == 200
    assert created.json()["official_domain"] == "example.test"
    assert created.json()["aliases"] == ["examplebrand"]
    assert any(record["key"] == "example-brand" for record in records.json())
    assert removed.status_code == 200
    assert all(record["key"] != "example-brand" for record in records_after.json())
    engine.dispose()

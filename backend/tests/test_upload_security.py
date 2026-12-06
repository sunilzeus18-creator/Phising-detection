import io

from fastapi.testclient import TestClient
import cv2
from PIL import Image
import pytest

from app import main
from app.auth import CurrentUser
from app.logo_analyzer import analyze_image


def _png_bytes(size=(16, 16)):
    output = io.BytesIO()
    Image.new("RGB", size, "white").save(output, format="PNG")
    return output.getvalue()


def _qr_png_bytes(payload):
    qr = cv2.QRCodeEncoder_create().encode(payload)
    qr = cv2.copyMakeBorder(qr, 8, 8, 8, 8, cv2.BORDER_CONSTANT, value=255)
    qr = cv2.resize(qr, (384, 384), interpolation=cv2.INTER_NEAREST)
    encoded, image = cv2.imencode(".png", qr)
    assert encoded
    return image.tobytes()


def _authenticated_client(monkeypatch):
    user = CurrentUser("user-id", "user@example.test", "user", "token", 0)
    monkeypatch.setitem(main.app.dependency_overrides, main._user, lambda: user)
    monkeypatch.setattr(main, "_save", lambda result, _user: {**result, "id": "scan-id"})
    return TestClient(main.app)


def test_multimodal_rejects_empty_submission_and_mismatched_image_mime(monkeypatch):
    client = _authenticated_client(monkeypatch)

    empty = client.post("/api/v1/scan/multimodal", data={})
    spoofed = client.post(
        "/api/v1/scan/multimodal",
        files={"file": ("sample.png", _png_bytes(), "image/jpeg")},
    )

    assert empty.status_code == 422
    assert spoofed.status_code == 415


def test_multimodal_combines_message_url_and_brand_context(monkeypatch):
    monkeypatch.setattr(main, "predict_url", lambda _url: {
        "available": False,
        "predicted_label": None,
        "class_probabilities": {},
        "confidence": None,
        "model_version": None,
    })
    monkeypatch.setattr(main, "run_message_prediction", lambda _text: {
        "available": False,
        "predicted_label": None,
        "class_probabilities": {},
        "confidence": None,
        "model_version": None,
    })
    client = _authenticated_client(monkeypatch)

    response = client.post(
        "/api/v1/scan/multimodal",
        data={
            "text": "Your SBI account will be blocked. Update KYC immediately.",
            "url": "https://sbi-secure-login.example.test/kyc",
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["url_analysis"]["registered_domain"] == "example.test"
    assert result["cross_modal"]["relationships"][0]["brand"] == "State Bank of India"
    assert result["cross_modal"]["relationships"][0]["adds_risk_points"] is False
    assert {item["source"] for item in result["evidence"]} >= {
        "message_rules",
        "url_analysis",
    }


def test_logo_upload_validates_declared_mime_against_image_content(monkeypatch):
    client = _authenticated_client(monkeypatch)

    response = client.post(
        "/api/v1/scan/logo",
        files={"file": ("sample.png", _png_bytes(), "image/jpeg")},
    )

    assert response.status_code == 415


def test_image_decoder_enforces_supported_formats_and_pixel_limit(monkeypatch):
    bmp = io.BytesIO()
    Image.new("RGB", (4, 4), "white").save(bmp, format="BMP")
    assert analyze_image(_png_bytes())["format"] == "PNG"
    with pytest.raises(ValueError):
        analyze_image(bmp.getvalue())

    monkeypatch.setattr("app.logo_analyzer.MAX_IMAGE_PIXELS", 100)
    with pytest.raises(ValueError):
        analyze_image(_png_bytes((11, 10)))


def test_image_decoder_uses_opencv_when_zbar_is_unavailable(monkeypatch):
    payload = "https://example.test/qr-check"
    monkeypatch.setattr("app.logo_analyzer.qrdecode", None)
    result = analyze_image(_qr_png_bytes(payload))

    assert payload in result["qr_payloads"]
    assert result["qr_decode_status"] == "complete"
    assert result["qr_decoder"] == "opencv"


def test_logo_scan_decodes_qr_and_passively_analyzes_its_url(monkeypatch):
    client = _authenticated_client(monkeypatch)
    payload = "https://example.test/guide"

    response = client.post(
        "/api/v1/scan/logo",
        files={"file": ("sample.png", _qr_png_bytes(payload), "image/png")},
    )

    assert response.status_code == 200
    result = response.json()
    assert payload in result["visual"]["qr_payloads"]
    assert result["visual"]["qr_analysis"][0]["status"] == "extracted"
    assert result["url_analyses"][0]["registered_domain"] == "example.test"
    assert result["url_analyses"][0]["brand_match"]["status"] == "no_configured_brand_match"

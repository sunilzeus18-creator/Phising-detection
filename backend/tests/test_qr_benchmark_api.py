import csv
import io
import zipfile

from fastapi.testclient import TestClient
from PIL import Image
import pytest

from app import main, qr_benchmark_dataset
from app.auth import CurrentUser
from app.benchmark_dataset import DatasetUnavailableError
from app.qr_benchmark_dataset import QrDatasetFormatError
from app.url_benchmark_dataset import UrlDatasetUnavailableError


def _png_bytes(color):
    output = io.BytesIO()
    Image.new("RGB", (32, 32), color).save(output, format="PNG")
    return output.getvalue()


def _write_qr_archive(path, unsafe_path=False):
    rows = [
        {
            "sample_id": "QR0001",
            "image_png": "images/genuine/genuine_website/QR0001.png",
            "main_label": "genuine",
            "category": "genuine_website",
            "payload_type": "https_url",
            "decoded_payload": "https://example.test/guide",
            "verification_status": "synthetic_unverified",
            "source": "synthetic_generated",
            "is_real_world_malware": "no",
            "notes": "Synthetic example only.",
        },
        {
            "sample_id": "QR1001",
            "image_png": "images/malicious/brand_impersonation/QR1001.png",
            "main_label": "malicious",
            "category": "brand_impersonation",
            "payload_type": "https_url",
            "decoded_payload": "https://paypa1.example.invalid/login",
            "verification_status": "synthetic_unverified",
            "source": "synthetic_generated",
            "is_real_world_malware": "no",
            "notes": "Synthetic example only.",
        },
    ]
    if unsafe_path:
        rows[0]["image_png"] = "images/genuine/../../outside.png"
    metadata = io.StringIO(newline="")
    writer = csv.DictWriter(metadata, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("PhishGuard_QR_Dataset_2000/metadata.csv", metadata.getvalue())
        archive.writestr(
            "PhishGuard_QR_Dataset_2000/images/genuine/genuine_website/QR0001.png",
            _png_bytes("white"),
        )
        archive.writestr(
            "PhishGuard_QR_Dataset_2000/images/malicious/brand_impersonation/QR1001.png",
            _png_bytes("black"),
        )


def _unavailable_messages():
    raise DatasetUnavailableError("message dataset unavailable")


def _unavailable_urls():
    raise UrlDatasetUnavailableError("URL dataset unavailable")


def _unavailable_domains():
    raise main.DomainDatasetUnavailableError("Domain dataset unavailable")


def _unavailable_emails():
    raise main.EmailDatasetUnavailableError("Email dataset unavailable")


def _authorized_client(monkeypatch, archive_path):
    qr_benchmark_dataset._cached_signature = None
    qr_benchmark_dataset._cached_dataset = None
    monkeypatch.setattr(qr_benchmark_dataset, "dataset_path", lambda: archive_path)
    monkeypatch.setattr(main, "load_qr_dataset", qr_benchmark_dataset.load_qr_dataset)
    monkeypatch.setattr(main, "read_qr_image", qr_benchmark_dataset.read_qr_image)
    monkeypatch.setattr(main, "load_message_records", _unavailable_messages)
    monkeypatch.setattr(main, "load_url_dataset", _unavailable_urls)
    monkeypatch.setattr(main, "load_domain_dataset", _unavailable_domains)
    monkeypatch.setattr(main, "load_email_dataset", _unavailable_emails)
    user = CurrentUser("user-id", "user@example.test", "user", "token", 0)
    monkeypatch.setitem(main.app.dependency_overrides, main._user, lambda: user)
    return TestClient(main.app)


def test_qr_sample_api_filters_labels_advances_and_downloads_png(tmp_path, monkeypatch):
    archive_path = tmp_path / "qr-samples.zip"
    _write_qr_archive(archive_path)
    client = _authorized_client(monkeypatch, archive_path)

    genuine = client.get("/api/benchmark/qr/sample", params={"label": "genuine"})
    malicious = client.get("/api/benchmark/qr/sample", params={"label": "malicious"})
    next_genuine = client.get(
        "/api/benchmark/qr/sample",
        params={"label": "genuine", "exclude_ids": "QR0001"},
    )
    image = client.get("/api/benchmark/qr/sample/QR1001/image")

    assert genuine.status_code == 200
    assert genuine.json()["ground_truth"] == "genuine"
    assert genuine.json()["source"] == "synthetic_generated"
    assert genuine.json()["download_filename"] == "qr-genuine-QR0001.png"
    assert malicious.status_code == 200
    assert malicious.json()["ground_truth"] == "malicious"
    assert malicious.json()["category"] == "brand_impersonation"
    assert next_genuine.status_code == 404
    assert image.status_code == 200
    assert image.headers["content-type"] == "image/png"
    assert image.headers["content-disposition"] == 'attachment; filename="qr-malicious-QR1001.png"'
    assert image.content.startswith(b"\x89PNG\r\n\x1a\n")


def test_qr_dataset_is_reported_as_configured_with_real_archive_counts(tmp_path, monkeypatch):
    archive_path = tmp_path / "qr-samples.zip"
    _write_qr_archive(archive_path)
    client = _authorized_client(monkeypatch, archive_path)
    monkeypatch.setattr(
        main,
        "load_message_records",
        lambda: [{"label": 0}, {"label": 1}],
    )

    modalities = client.get("/api/benchmark/modalities")
    counts = client.get("/api/benchmark/counts")

    configured = {item["modality"]: item["configured"] for item in modalities.json()["modalities"]}
    assert configured["qr_codes"] is True
    assert counts.json()["modalities"]["qr_codes"] == {
        "genuine": 1,
        "malicious": 1,
        "sampled_genuine": 1,
        "sampled_malicious": 1,
    }


def test_qr_metadata_rejects_archive_path_traversal(tmp_path, monkeypatch):
    archive_path = tmp_path / "unsafe-qr-samples.zip"
    _write_qr_archive(archive_path, unsafe_path=True)

    _authorized_client(monkeypatch, archive_path)
    with pytest.raises(QrDatasetFormatError, match="unsafe image path"):
        qr_benchmark_dataset.load_qr_dataset()

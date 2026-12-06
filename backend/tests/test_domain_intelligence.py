import csv
import io
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from app import main
from app.auth import CurrentUser
from app.dataset_importer import import_openphish, import_phishtank, run_dataset_import
from app.domain_classifier import (
    analyze_idn_homograph,
    classify_domain_heuristically,
    normalize_domain_full,
)
from app.domain_intelligence import assess_domain_intelligence, get_domain_intel_stats
from app.storage import Base, DatasetImportRun, DomainIntelligence
from app.url_analyzer import DEFAULT_BRAND_RECORDS, analyze_url_details


def test_normalization_and_psl_registrable_domain():
    norm_sub = normalize_domain_full("https://paypal.com.security-check.example.test/verify?a=1")
    assert norm_sub["normalized_domain"] == "paypal.com.security-check.example.test"
    assert norm_sub["registrable_domain"] == "example.test"

    norm_in = normalize_domain_full("HTTPS://WWW.SBI.CO.IN:443/login")
    assert norm_in["normalized_domain"] == "www.sbi.co.in"
    assert norm_in["registrable_domain"] == "sbi.co.in"
    assert norm_in["public_suffix"] == "co.in"

    norm_shared = normalize_domain_full("https://evil-app.github.io/login")
    assert norm_shared["registrable_domain"] == "github.io"
    assert norm_shared["registrable_domain_private"] == "evil-app.github.io"
    assert norm_shared["is_shared_hosting_suffix"] is True


def test_homograph_detection_records_exact_characters_and_scripts():
    # Cyrillic 'а' (U+0430) and 'р' (U+0440)
    cyrillic = analyze_idn_homograph("раypal.example.test")
    assert cyrillic["mixed_scripts"] is True
    assert cyrillic["latin_cyrillic_lookalike"] is True
    assert cyrillic["is_homograph_suspicious"] is True
    codepoints = {item["codepoint"] for item in cyrillic["confusable_characters"]}
    assert "U+0440" in codepoints
    assert "U+0430" in codepoints
    assert any("Cyrillic" in r for r in cyrillic["reasons"])

    # Punycode Cyrillic 'аррӏе' (xn--80ak6aa92e)
    puny = analyze_idn_homograph("xn--80ak6aa92e.example.test")
    assert puny["has_punycode"] is True
    assert puny["is_homograph_suspicious"] is True
    assert puny["confusable_skeleton"] == "apple.example.test"

    # Greek omicron 'ο' (U+03BF)
    greek = analyze_idn_homograph("gοοgle.example.test")
    assert greek["latin_greek_lookalike"] is True
    assert greek["is_homograph_suspicious"] is True
    assert any(item["codepoint"] == "U+03BF" for item in greek["confusable_characters"])

    # Legitimate single-script non-ASCII IDN must NOT be labeled a homograph attack
    legit_idn = analyze_idn_homograph("münchen.de")
    assert legit_idn["mixed_scripts"] is False
    assert legit_idn["is_homograph_suspicious"] is False


@pytest.mark.parametrize(
    ("domain", "expected_class", "expected_brand"),
    [
        ("paypal-verify-login.example", "combo_squatting", "PayPal"),
        ("secure-hdfcbank-kyc.top", "combo_squatting", "HDFC Bank"),
        ("раypal.example", "homograph", "PayPal"),
        ("xn--80ak6aa92e.example", "homograph", "Apple"),
        ("paypa1.example", "typosquatting", "PayPal"),
        ("paypal.com", "legitimate", "PayPal"),
        ("generated-test-42.example.test", "suspicious_unverified", None),
    ],
)
def test_domain_classification_separates_attacks_legit_and_unverified(
    domain, expected_class, expected_brand
):
    result = classify_domain_heuristically(domain, DEFAULT_BRAND_RECORDS)
    assert result["classification"] == expected_class
    assert result["brand_name"] == expected_brand
    assert result["classification"] != "confirmed_phishing"


def _build_temp_datasets(base: Path) -> Path:
    (base / "tranco").mkdir(parents=True, exist_ok=True)
    (base / "typosquatting").mkdir(parents=True, exist_ok=True)
    (base / "phishtank").mkdir(parents=True, exist_ok=True)
    (base / "openphish").mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(base / "tranco" / "top-1m.csv.zip", "w") as zf:
        zf.writestr("top-1m.csv", "1,google.com\n2,paypal.com\n3,forms.gle\n4,github.io\n")

    with (base / "typosquatting" / "1_Raw_Domain_Dataset_labeled.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Domain", "class"])
        w.writerow(["google.com", "legit"])
        w.writerow(["example-legit-partner.org", "legit"])
        w.writerow(["x9k2m1q8z.net", "dga"])

    with (base / "typosquatting" / "processed_dataframe.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Domain", "class"])
        w.writerow(["google.com", "NotTypo"])
        w.writerow(["example-legit-partner.org", "NotTypo"])
        w.writerow(["x9k2m1q8z.net", "Typo"])

    with (base / "typosquatting" / "typosquatting_enriched_db_sample_domain_only.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["domain"])
        w.writerow(["tiny.delivery"])
        w.writerow(["paypal-verify-login.org"])

    with (base / "phishtank" / "online-valid.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["phish_id", "url", "phish_detail_url", "submission_time", "verified", "verification_time", "online", "target"])
        w.writerow(["1001", "https://allegro.modernforce.cfd/19gr", "http://www.phishtank.com/phish_detail.php?phish_id=1001", "2026-12-06T10:00:00+00:00", "yes", "2026-12-06T11:00:00+00:00", "yes", "Allegro"])
        w.writerow(["1002", "https://forms.gle/abused-form", "http://www.phishtank.com/phish_detail.php?phish_id=1002", "2026-12-06T10:00:00+00:00", "yes", "2026-12-06T11:00:00+00:00", "yes", "Other"])
        w.writerow(["1003", "https://allegro.modernforce.cfd/second-path", "http://www.phishtank.com/phish_detail.php?phish_id=1003", "2026-12-06T10:05:00+00:00", "yes", "2026-12-06T11:05:00+00:00", "yes", "Allegro"])

    (base / "openphish" / "feed.txt").write_text(
        "https://evil-user.github.io/login\nhttps://allegro.modernforce.cfd/dup\n",
        encoding="utf-8",
    )
    return base


def test_dataset_importer_deduplicates_idempotently_and_preserves_sources(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'intel.db'}")
    Base.metadata.create_all(engine)
    TestSession = sessionmaker(bind=engine, expire_on_commit=False)
    data_dir = _build_temp_datasets(tmp_path / "raw")

    with TestSession() as db:
        first = run_dataset_import(data_dir=data_dir, download=False, brand_records=DEFAULT_BRAND_RECORDS, db=db)
        assert first["ok"] is True
        total_after_first = db.scalar(select(func.count(DomainIntelligence.id)))
        # 4 tranco + 1 extra legit + 1 typo (upgraded from dga) + 2 enriched + 1 phishtank + 1 openphish = 10
        assert total_after_first == 10

        # Tranco forms.gle must NOT be overwritten to confirmed_phishing
        forms = db.scalar(select(DomainIntelligence).where(DomainIntelligence.normalized_domain == "forms.gle"))
        assert forms.classification == "legitimate"
        assert forms.source == "tranco"

        # dga -> Typo upgrade from processed_dataframe.csv
        typo = db.scalar(select(DomainIntelligence).where(DomainIntelligence.normalized_domain == "x9k2m1q8z.net"))
        assert typo.classification == "typosquatting"

        # Enriched sample classified without blindly calling tiny.delivery malicious
        tiny = db.scalar(select(DomainIntelligence).where(DomainIntelligence.normalized_domain == "tiny.delivery"))
        assert tiny.classification == "suspicious_unverified"
        combo = db.scalar(select(DomainIntelligence).where(DomainIntelligence.normalized_domain == "paypal-verify-login.org"))
        assert combo.classification == "combo_squatting"
        assert combo.brand_name == "PayPal"

        # PhishTank verified record preserves attribution
        pt = db.scalar(select(DomainIntelligence).where(DomainIntelligence.normalized_domain == "allegro.modernforce.cfd"))
        assert pt.classification == "confirmed_phishing"
        assert pt.brand_name == "Allegro"
        assert pt.verification_status == "verified"
        assert pt.risk_level == "Critical"

        # Re-import must be idempotent (0 new rows, no duplicate errors)
        second = run_dataset_import(data_dir=data_dir, download=False, brand_records=DEFAULT_BRAND_RECORDS, db=db)
        assert second["total_imported"] == 0
        assert second["total_updated"] == 0
        assert db.scalar(select(func.count(DomainIntelligence.id))) == total_after_first

        # Shared hosting subdomain must NOT inherit github.io's legitimate status
        sub_shared = assess_domain_intelligence("https://benign-or-unknown.github.io/page", DEFAULT_BRAND_RECORDS, db=db)
        assert sub_shared["database_matched"] is False
        assert sub_shared["prediction_source"] == "heuristic_prediction"

        # Known confirmed phishing domain matched in DB
        phish_assess = assess_domain_intelligence("https://allegro.modernforce.cfd/login", DEFAULT_BRAND_RECORDS, db=db)
        assert phish_assess["database_matched"] is True
        assert phish_assess["prediction_source"] == "database_match"
        assert phish_assess["classification"] == "confirmed_phishing"
        assert phish_assess["risk_level"] == "Critical"

    engine.dispose()


def test_importer_handles_unavailable_or_rate_limited_feeds_safely(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'fail.db'}")
    Base.metadata.create_all(engine)
    TestSession = sessionmaker(bind=engine, expire_on_commit=False)
    empty_dir = tmp_path / "empty_raw"
    empty_dir.mkdir()

    with TestSession() as db:
        pt_res = import_phishtank(db, DEFAULT_BRAND_RECORDS, data_dir=empty_dir, download=False)
        op_res = import_openphish(db, DEFAULT_BRAND_RECORDS, data_dir=empty_dir, download=False)
        assert pt_res["status"] == "unavailable"
        assert op_res["status"] == "unavailable"
        stats = get_domain_intel_stats(db)
        assert stats["import_summary"]["failed_or_unavailable_runs"] == 2

    engine.dispose()


def test_url_scanner_message_checker_and_dashboard_apis(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'api.db'}")
    Base.metadata.create_all(engine)
    TestSession = sessionmaker(bind=engine, expire_on_commit=False)
    data_dir = _build_temp_datasets(tmp_path / "raw")

    with TestSession() as db:
        run_dataset_import(data_dir=data_dir, download=False, brand_records=DEFAULT_BRAND_RECORDS, db=db)

    user = CurrentUser("user-id", "user@example.test", "user", "token", 0)
    admin = CurrentUser("admin-id", "admin@example.test", "admin", "token", 0)

    monkeypatch.setattr(main, "Session", TestSession)
    monkeypatch.setattr("app.url_analyzer.assess_domain_intelligence", lambda raw, recs, existing_brand_match=None, db=None: _assess_with_session(TestSession, raw, recs, existing_brand_match))
    monkeypatch.setattr(main, "_effective_brand_records", lambda: DEFAULT_BRAND_RECORDS)
    monkeypatch.setattr(main, "predict_url", lambda _url: {"available": False, "predicted_label": None, "class_probabilities": {}, "confidence": None, "model_version": None, "note": "none"})
    monkeypatch.setattr(main, "run_message_prediction", lambda _text: {"available": False, "predicted_label": None, "class_probabilities": {}, "confidence": None, "suspicious_phrases": [], "detected_language": "en", "urls": [], "model_version": None, "confidence_note": "none"})
    monkeypatch.setattr(main, "_save", lambda result, _u: {**result, "id": "scan1234"})
    monkeypatch.setitem(main.app.dependency_overrides, main._user, lambda: user)

    client = TestClient(main.app)

    # 1. URL scan hits confirmed_phishing in DB
    url_scan = client.post("/api/v1/scan/url", json={"url": "https://allegro.modernforce.cfd/verify"})
    assert url_scan.status_code == 200
    body = url_scan.json()
    assert body["verdict"] == "PHISHING"
    assert body["risk_category"] == "CRITICAL"
    assert body["domain_intelligence"]["database_matched"] is True
    assert body["domain_intelligence"]["classification"] == "confirmed_phishing"

    # 1b. URL scan of genuine DB domain classifies as SAFE / GENUINE
    legit_scan = client.post("/api/v1/scan/url", json={"url": "https://google.com"})
    assert legit_scan.status_code == 200
    legit_body = legit_scan.json()
    assert legit_body["verdict"] == "SAFE"
    assert legit_body["url_verdict"] == "GENUINE / SAFE"
    assert legit_body["domain_intelligence"]["classification"] == "legitimate"

    # 1c. URL scan of typosquatting DB domain classifies as PHISHING
    typo_scan = client.post("/api/v1/scan/url", json={"url": "https://x9k2m1q8z.net"})
    assert typo_scan.status_code == 200
    assert typo_scan.json()["verdict"] == "PHISHING"

    # 1d. Benchmark domain sample cycling & evaluation
    from app import domain_benchmark_dataset
    domain_benchmark_dataset._cached_key = None
    domain_benchmark_dataset._cached_dataset = None
    monkeypatch.setattr(domain_benchmark_dataset, "Session", TestSession)

    mods_resp = client.get("/api/benchmark/modalities")
    assert mods_resp.status_code == 200
    assert any(m["modality"] == "domains" and m["configured"] for m in mods_resp.json()["modalities"])

    dom_gen = client.get("/api/benchmark/domain/sample", params={"label": "genuine"})
    assert dom_gen.status_code == 200
    assert dom_gen.json()["ground_truth"] == "genuine"
    assert dom_gen.json()["url"].startswith("https://")

    dom_gen_next = client.get(
        "/api/benchmark/domain/sample",
        params={"label": "genuine", "exclude_ids": dom_gen.json()["id"]},
    )
    assert dom_gen_next.status_code == 200
    assert dom_gen_next.json()["id"] != dom_gen.json()["id"]

    dom_fake = client.get("/api/benchmark/domain/sample", params={"label": "fake"})
    assert dom_fake.status_code == 200
    assert dom_fake.json()["ground_truth"] == "fake"

    eval_resp = client.post("/api/benchmark/evaluate", json={"scope": "domains"})
    assert eval_resp.status_code == 200
    assert eval_resp.json()["per_modality"]["domains"]["configured"] is True
    assert eval_resp.json()["accuracy"] == 1.0

    # 2. Message checker detects embedded phishing domain from DB
    msg_scan = client.post("/api/v1/scan/message", json={"text": "Verify now at https://evil-user.github.io/login"})
    assert msg_scan.status_code == 200
    msg_body = msg_scan.json()
    assert msg_body["verdict"] == "PHISHING"
    assert msg_body["url_analyses"][0]["domain_intelligence"]["database_matched"] is True

    # 3. Stats, records, search, filter, and CSV export
    stats_resp = client.get("/api/v1/domain-intel/stats")
    assert stats_resp.status_code == 200
    assert stats_resp.json()["total_records"] == 10
    assert stats_resp.json()["total_confirmed_phishing"] == 2

    recs_resp = client.get("/api/v1/domain-intel/records?classification=confirmed_phishing&search=allegro")
    assert recs_resp.status_code == 200
    assert recs_resp.json()["total"] == 1
    assert recs_resp.json()["items"][0]["normalized_domain"] == "allegro.modernforce.cfd"

    csv_resp = client.get("/api/v1/domain-intel/export.csv?classification=confirmed_phishing")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    rows = list(csv.reader(io.StringIO(csv_resp.text)))
    assert len(rows) == 3  # header + 2 confirmed_phishing rows

    # 4. Refresh endpoint requires admin
    denied = client.post("/api/v1/admin/domain-intel/refresh", json={"sources": ["openphish"], "download": False})
    assert denied.status_code == 401 or denied.status_code == 403

    monkeypatch.setitem(main.app.dependency_overrides, main._admin, lambda: admin)
    # Run refresh with local raw dir patched
    monkeypatch.setattr("app.dataset_importer.DEFAULT_RAW_DATA_DIR", data_dir)
    refresh_resp = client.post("/api/v1/admin/domain-intel/refresh", json={"sources": ["openphish"], "download": False})
    assert refresh_resp.status_code == 200
    assert refresh_resp.json()["runs"][0]["source"] == "openphish"

    engine.dispose()


def _assess_with_session(TestSession, raw, recs, existing_brand_match):
    with TestSession() as db:
        return assess_domain_intelligence(raw, recs, existing_brand_match=existing_brand_match, db=db)

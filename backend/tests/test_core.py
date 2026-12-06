import pytest
from app.ssrf import assert_safe_url, is_public_ip
from app.url_analyzer import analyze_url
from app.message_analyzer import analyze_message
from app.fusion import fuse

def test_ssrf_blocks_private():
    for u in ["http://127.0.0.1/", "http://10.0.0.5/", "http://192.168.1.1/", "http://169.254.169.254/", "ftp://x.com"]:
        with pytest.raises(ValueError): assert_safe_url(u)
    assert is_public_ip("8.8.8.8")

def test_brand_impersonation():
    labels = " ".join(s["label"] for s in analyze_url("http://sbi-secure-login.top/kyc"))
    assert "sbi" in labels and ".top" in labels

def test_tamil_and_tanglish():
    sig, links = analyze_message("அவசரம்! உங்கள் KYC update செய்யுங்கள் https://x.top/a")
    assert len(sig) >= 2 and links == ["https://x.top/a"]

def test_fusion_bounds():
    result = fuse([])
    assert result["verdict"] == "UNVERIFIED"
    assert result["confidence"] == 0
    assert fuse([{"label": "weak signal", "points": 5}])["verdict"] == "UNVERIFIED"
    assert fuse([{"label": "several signals", "points": 30}])["verdict"] == "SUSPICIOUS"
    assert fuse([{"label": "strong signals", "points": 60}])["verdict"] == "PHISHING"
    assert fuse([{"label": "x", "points": 500}])["risk_score"] == 100


def test_fusion_exposes_configurable_categories_and_cautious_actions(monkeypatch):
    monkeypatch.setenv("PHISHGUARD_RISK_THRESHOLDS", "20,40,60")

    assert fuse([{"label": "moderate", "points": 20}])["risk_category"] == "MEDIUM"
    high = fuse([{"label": "high", "points": 40}])
    assert high["risk_category"] == "HIGH"
    assert high["recommended_actions"]
    assert "not statistically calibrated" in high["confidence_basis"]
    assert fuse([{"label": "critical", "points": 60}])["risk_category"] == "CRITICAL"

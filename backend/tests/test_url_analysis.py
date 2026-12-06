import pytest

from app.ssrf import assert_safe_url, is_public_ip, validate_resolved_addresses
from app.url_analyzer import analyze_url_details, compare_domain_similarity


@pytest.mark.parametrize(
    ("url", "registered_domain"),
    [
        ("https://sbi.co.in/", "sbi.co.in"),
        ("https://www.sbi.co.in/login", "sbi.co.in"),
        ("https://paypal.com.security-check.example.test/verify", "example.test"),
    ],
)
def test_registered_domain_and_official_brand_matching(url, registered_domain):
    result = analyze_url_details(url)

    assert result["registered_domain"] == registered_domain
    if registered_domain == "sbi.co.in":
        assert result["brand_match"]["match"]["match_type"] in {
            "registered_domain_match",
            "approved_subdomain_match",
        }
    else:
        assert result["brand_match"]["match"]["brand"] == "PayPal"
        assert "not paypal.com" in result["brand_match"]["reasons"][0]


@pytest.mark.parametrize(
    ("url", "brand"),
    [
        ("https://paypa1.com/", "PayPal"),
        ("https://pay-pal.example.test/", "PayPal"),
        ("https://g00gle.example.test/", "Google"),
        ("https://amaz0n.example.test/", "Amazon"),
        ("https://micros0ft.example.test/", "Microsoft"),
    ],
)
def test_typosquatting_similarity_is_explained_without_claiming_ownership(url, brand):
    result = analyze_url_details(url)

    assert result["brand_match"]["status"] == "possible_lookalike"
    assert result["brand_match"]["match"]["brand"] == brand
    assert result["brand_match"]["similarity"]["similarity_percent"] >= 78


def test_unicode_idn_and_punycode_are_reported():
    unicode_result = analyze_url_details("https://раypal.example.test/")
    punycode_result = analyze_url_details("https://xn--80ak6aa92e.example.test/")

    assert unicode_result["idn"]["mixed_scripts"] is True
    assert unicode_result["idn"]["confusable_characters"]
    assert "xn--" in punycode_result["ascii_punycode_domain"]
    assert punycode_result["idn"]["has_punycode"] is True


def test_invalid_idna_host_keeps_diagnostics():
    result = analyze_url_details("https://example\u202e.test/")

    assert result["valid"] is True
    assert result["idn"]["idna_valid"] is False
    assert result["idn"]["bidi_control_characters"]
    assert any("IDNA validity" in signal["label"] for signal in result["signals"])


def test_ip_url_structure_and_passive_checks():
    result = analyze_url_details("http://[::1]:8080/a?x=1#fragment")

    assert result["structure"]["is_ip_address"] is True
    assert result["structure"]["port"] == 8080
    assert result["structure"]["has_fragment"] is True
    assert result["active_checks"]["dns"]["status"] == "not_checked"
    assert result["active_checks"]["threat_intelligence"]["status"] == "not_configured"


def test_similarity_returns_the_best_brand_candidate():
    result = compare_domain_similarity("g00gle.example.test")

    assert result[0]["brand"] == "Google"
    assert result[0]["similarity_percent"] >= 90


@pytest.mark.parametrize("url", ["https://example.com/terms", "https://example.invalid/login"])
def test_reserved_example_host_is_not_reported_as_brand_impersonation(url):
    result = analyze_url_details(url)

    assert result["brand_match"]["status"] == "no_configured_brand_match"
    assert not any("Hostname label" in signal["label"] for signal in result["signals"])


def test_ssrf_validation_requires_and_pins_public_resolution():
    assert is_public_ip("8.8.8.8")
    assert validate_resolved_addresses(["8.8.8.8"]) == ("8.8.8.8",)
    with pytest.raises(ValueError):
        assert_safe_url("https://example.test")
    with pytest.raises(ValueError):
        assert_safe_url("http://127.0.0.1/")
    with pytest.raises(ValueError):
        validate_resolved_addresses(["8.8.8.8", "10.0.0.1"])

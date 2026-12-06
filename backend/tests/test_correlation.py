from app.correlation import analyze_qr_payloads, build_evidence, correlate_scan
from app.url_analyzer import DEFAULT_BRAND_RECORDS, analyze_url_details


def test_message_brand_and_unrelated_url_are_correlated_without_extra_points():
    url = "https://sbi-secure-login.example.test/kyc"
    result = correlate_scan(
        "Your SBI account will be blocked. Update KYC now.",
        [analyze_url_details(url)],
        DEFAULT_BRAND_RECORDS,
    )

    assert result["mentioned_brands"][0]["brand"] == "State Bank of India"
    relationship = result["relationships"][0]
    assert relationship["submitted_registered_domain"] == "example.test"
    assert relationship["evidence_sources"] == ["message", "url"]
    assert relationship["adds_risk_points"] is False
    assert relationship["reference_status"] == "unverified_seed"


def test_short_brand_alias_requires_word_boundaries():
    result = correlate_scan(
        "A responsible person can help.",
        [analyze_url_details("https://mysbi-login.example.test/")],
        DEFAULT_BRAND_RECORDS,
    )

    assert result["mentioned_brands"] == []
    assert result["relationships"] == []


def test_qr_payloads_are_parsed_without_visiting_or_executing_them():
    results = analyze_qr_payloads(
        [
            "https://example.test/verify",
            "upi://pay?pa=merchant%40upi&pn=Shop&am=25.00&cu=INR",
            "javascript:alert(1)",
        ]
    )

    assert [item["type"] for item in results] == [
        "url",
        "upi_payment_request",
        "other",
    ]
    assert results[0]["status"] == "extracted"
    assert results[1]["payee_vpa"] == "merchant@upi"
    assert results[1]["amount"] == "25.00"
    assert results[1]["vpa_format_valid"] is True
    assert results[2]["status"] == "decoded_unclassified"


def test_evidence_keeps_module_attribution_separate():
    evidence = build_evidence(
        message_signals=[{"label": "Urgency language", "points": 10}],
        url_analyses=[
            {
                "input_url": "https://example.test",
                "signals": [{"label": "Uses HTTP", "points": 5}],
            }
        ],
    )

    assert [(item["source"], item["points"]) for item in evidence] == [
        ("message_rules", 10),
        ("url_analysis", 5),
    ]

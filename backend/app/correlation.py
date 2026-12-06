"""Local cross-modal evidence relationships for PhishGuard scan results."""

from __future__ import annotations

import re
from collections.abc import Sequence
from urllib.parse import parse_qs, urlsplit


def _normalized_alias(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.casefold()).strip()


def _contains_alias(text: str, alias: str) -> bool:
    normalized_alias = _normalized_alias(alias)
    if not normalized_alias:
        return False
    return re.search(
        rf"(?<![a-z0-9]){re.escape(normalized_alias)}(?![a-z0-9])",
        text,
    ) is not None


def correlate_scan(text: str, url_analyses: Sequence[dict], brand_records: Sequence[dict]) -> dict:
    """Relate a mentioned brand to a lookalike or unrelated submitted URL.

    Relationships explain contextual evidence and do not add risk points; the
    underlying message and URL signals remain separately attributable.
    """
    normalized_text = _normalized_alias(text)
    mentioned = []
    for record in brand_records:
        aliases = record.get("aliases") or [record.get("brand", "")]
        if any(_contains_alias(normalized_text, str(value)) for value in aliases):
            mentioned.append(record)

    relationships = []
    for brand in mentioned:
        aliases = {
            _normalized_alias(str(alias))
            for alias in brand.get("aliases", [brand.get("brand", "")])
        }
        brand_key = brand.get("key")
        for analysis in url_analyses:
            match = analysis.get("brand_match") or {}
            matched_record = match.get("match") or {}
            similar_record = match.get("similarity") or {}
            associated_brand = matched_record.get("brand") or similar_record.get("brand")
            associated_key = matched_record.get("brand_key") or similar_record.get("brand_key")
            host_text = _normalized_alias(
                f"{analysis.get('original_domain', '')} {analysis.get('registered_domain', '')}"
            )
            refers_to_brand = (
                associated_key == brand_key
                or associated_brand == brand.get("brand")
                or any(_contains_alias(host_text, alias) for alias in aliases)
            )
            registered_domain = analysis.get("registered_domain")
            official_domains = {
                str(domain).casefold()
                for domain in (
                    brand.get("official_domain"),
                    *(brand.get("alternate_domains") or []),
                )
                if domain
            }
            if (
                not refers_to_brand
                or not registered_domain
                or registered_domain.casefold() in official_domains
            ):
                continue
            relationships.append(
                {
                    "type": "brand_context_domain_mismatch",
                    "brand": brand["brand"],
                    "brand_key": brand_key,
                    "official_domains": sorted(official_domains),
                    "submitted_registered_domain": registered_domain,
                    "url": analysis.get("input_url"),
                    "evidence_sources": ["message", "url"],
                    "explanation": (
                        f"The message mentions {brand['brand']}, while the URL's registered "
                        f"domain is {registered_domain}, not a configured official domain."
                    ),
                    "reference_status": brand.get("reference_status", "unverified_seed"),
                    "adds_risk_points": False,
                }
            )
    return {
        "mentioned_brands": [
            {"brand": record["brand"], "brand_key": record.get("key")}
            for record in mentioned
        ],
        "relationships": relationships,
        "note": "Cross-modal relationships are contextual evidence, not proof of impersonation.",
    }


def build_evidence(
    message_signals: Sequence[dict] = (),
    url_analyses: Sequence[dict] = (),
    email: dict | None = None,
    visual: dict | None = None,
) -> list[dict]:
    """Return a display-ready evidence list with module provenance."""
    evidence = [
        {
            "source": "message_rules",
            "label": signal["label"],
            "points": signal["points"],
        }
        for signal in message_signals
    ]
    for analysis in url_analyses:
        url = analysis.get("input_url")
        for signal in analysis.get("signals", []):
            evidence.append(
                {
                    "source": "url_analysis",
                    "url": url,
                    "label": signal["label"],
                    "points": signal["points"],
                }
            )
        intel = analysis.get("domain_intelligence")
        if intel and intel.get("database_matched"):
            evidence.append(
                {
                    "source": "domain_intelligence_db",
                    "url": url,
                    "label": (
                        f"Database match ({intel.get('dataset_source')}): "
                        f"{intel.get('classification')} [{intel.get('verification_status')}]"
                    ),
                }
            )
    if email:
        evidence.extend(
            {
                "source": "email_analysis",
                "label": signal["label"],
                "points": signal["points"],
            }
            for signal in email.get("signals", [])
        )
    if visual:
        for payload in visual.get("qr_payloads", []):
            evidence.append(
                {
                    "source": "qr_analysis",
                    "label": "Decoded QR payload; it was not opened or executed.",
                    "value": payload,
                }
            )
    return evidence


def analyze_qr_payloads(payloads: Sequence[str]) -> list[dict]:
    """Classify decoded QR contents without opening or executing them."""
    analyses = []
    for payload in payloads:
        parsed = urlsplit(payload)
        scheme = parsed.scheme.casefold()
        if scheme in {"http", "https"} and parsed.hostname:
            analyses.append(
                {
                    "type": "url",
                    "status": "extracted",
                    "payload": payload,
                    "url": payload,
                    "note": "URL was extracted only; it was not visited.",
                }
            )
        elif scheme == "upi" and parsed.netloc.casefold() == "pay":
            parameters = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=50)
            payee = (parameters.get("pa") or [""])[0]
            payee_name = (parameters.get("pn") or [""])[0]
            amount = (parameters.get("am") or [""])[0]
            currency = (parameters.get("cu") or [""])[0]
            analyses.append(
                {
                    "type": "upi_payment_request",
                    "status": "decoded_unverified",
                    "payload": payload,
                    "payee_vpa": payee,
                    "payee_name": payee_name,
                    "amount": amount,
                    "currency": currency,
                    "vpa_format_valid": bool(re.fullmatch(r"[A-Za-z0-9._-]{2,128}@[A-Za-z0-9.-]{2,64}", payee)),
                    "note": "Payment details were parsed only; no payment was initiated and recipient ownership was not verified.",
                }
            )
        else:
            analyses.append(
                {
                    "type": "other",
                    "status": "decoded_unclassified",
                    "payload": payload,
                    "note": "QR contents were decoded but not executed.",
                }
            )
    return analyses

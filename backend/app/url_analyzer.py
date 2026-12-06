"""Passive URL structure, IDN, and local-brand-reference analysis.

This module never resolves, fetches, redirects to, or opens a submitted URL.
"""

from __future__ import annotations

import ipaddress
import os
import re
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit

import idna
import tldextract

from .domain_classifier import (
    analyze_idn_homograph,
    confusable_skeleton,
    detect_combo_squatting,
)
from .domain_intelligence import assess_domain_intelligence

RISKY_TLDS = {"top", "xyz", "icu", "click", "work", "zip", "monster", "buzz", "gq", "tk"}
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly"}
REDIRECT_KEYS = {"url", "u", "redirect", "redirect_url", "next", "target", "continue", "return", "dest", "destination"}
UNSAFE_FILE_EXTENSIONS = {"exe", "scr", "hta", "js", "vbs", "bat", "cmd", "msi", "apk", "iso"}
DOCUMENT_EXTENSIONS = {"pdf", "doc", "docx", "jpg", "jpeg", "png", "txt", "html"}
PLACEHOLDER_HOST_LABELS = {"example"}

# Keep tldextract offline. Its normal default may download a public suffix list
# during a scan, which adds network activity and unpredictable latency.
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

DEFAULT_BRAND_RECORDS = [
    {
        "key": "sbi",
        "brand": "State Bank of India",
        "aliases": ["sbi", "statebankofindia"],
        "official_domain": "sbi.co.in",
        "alternate_domains": [],
        "approved_subdomains": ["www.sbi.co.in", "onlinesbi.sbi.co.in"],
        "category": "banking",
    },
    {
        "key": "hdfc",
        "brand": "HDFC Bank",
        "aliases": ["hdfc", "hdfcbank"],
        "official_domain": "hdfcbank.com",
        "alternate_domains": [],
        "approved_subdomains": ["www.hdfcbank.com", "netbanking.hdfcbank.com"],
        "category": "banking",
    },
    {
        "key": "icici",
        "brand": "ICICI Bank",
        "aliases": ["icici", "icicibank"],
        "official_domain": "icici.com",
        "alternate_domains": ["icicibank.com"],
        "approved_subdomains": ["www.icici.com", "www.icicibank.com"],
        "category": "banking",
    },
    {
        "key": "paytm",
        "brand": "Paytm",
        "aliases": ["paytm"],
        "official_domain": "paytm.com",
        "alternate_domains": [],
        "approved_subdomains": ["www.paytm.com", "paytm.com"],
        "category": "payments",
    },
    {
        "key": "phonepe",
        "brand": "PhonePe",
        "aliases": ["phonepe"],
        "official_domain": "phonepe.com",
        "alternate_domains": [],
        "approved_subdomains": ["www.phonepe.com"],
        "category": "payments",
    },
    {
        "key": "paypal",
        "brand": "PayPal",
        "aliases": ["paypal"],
        "official_domain": "paypal.com",
        "alternate_domains": [],
        "approved_subdomains": ["www.paypal.com", "www.paypalobjects.com"],
        "category": "payments",
    },
    {
        "key": "amazon",
        "brand": "Amazon",
        "aliases": ["amazon"],
        "official_domain": "amazon.in",
        "alternate_domains": ["amazon.com"],
        "approved_subdomains": ["www.amazon.in", "www.amazon.com"],
        "category": "e-commerce",
    },
    {
        "key": "google",
        "brand": "Google",
        "aliases": ["google", "googlepay"],
        "official_domain": "google.com",
        "alternate_domains": ["google.co.in"],
        "approved_subdomains": ["www.google.com", "pay.google.com", "www.google.co.in"],
        "category": "technology",
    },
    {
        "key": "irctc",
        "brand": "IRCTC",
        "aliases": ["irctc"],
        "official_domain": "irctc.co.in",
        "alternate_domains": [],
        "approved_subdomains": ["www.irctc.co.in"],
        "category": "government",
    },
    {
        "key": "microsoft",
        "brand": "Microsoft",
        "aliases": ["microsoft"],
        "official_domain": "microsoft.com",
        "alternate_domains": [],
        "approved_subdomains": ["www.microsoft.com", "login.microsoft.com"],
        "category": "technology",
    },
    {
        "key": "apple",
        "brand": "Apple",
        "aliases": ["apple"],
        "official_domain": "apple.com",
        "alternate_domains": [],
        "approved_subdomains": ["www.apple.com", "support.apple.com", "id.apple.com"],
        "category": "technology",
    },
    {
        "key": "facebook",
        "brand": "Facebook",
        "aliases": ["facebook", "meta"],
        "official_domain": "facebook.com",
        "alternate_domains": [],
        "approved_subdomains": ["www.facebook.com", "m.facebook.com"],
        "category": "social-media",
    },
    {
        "key": "indiapost",
        "brand": "India Post",
        "aliases": ["indiapost"],
        "official_domain": "indiapost.gov.in",
        "alternate_domains": [],
        "approved_subdomains": ["www.indiapost.gov.in"],
        "category": "courier",
    },
    {
        "key": "dhl",
        "brand": "DHL",
        "aliases": ["dhl"],
        "official_domain": "dhl.com",
        "alternate_domains": [],
        "approved_subdomains": ["www.dhl.com"],
        "category": "courier",
    },
]

# Retain the old mapping for code that imports it.
BRANDS = {
    record["key"]: record["official_domain"]
    for record in DEFAULT_BRAND_RECORDS
    if record["key"] in {"sbi", "hdfc", "icici", "paytm", "phonepe", "amazon", "google", "irctc"}
}

_CONFUSABLES = {
    "а": "a", "ɑ": "a", "α": "a",
    "е": "e", "ε": "e",
    "і": "i", "ι": "i", "ӏ": "l", "ⅼ": "l",
    "о": "o", "ο": "o", "օ": "o",
    "р": "p", "ρ": "p",
    "с": "c", "ϲ": "c",
    "х": "x", "χ": "x",
    "у": "y", "ν": "v",
    "ѕ": "s", "ԁ": "d",
    "Ь": "b", "к": "k", "м": "m", "т": "t",
    "０": "0", "１": "1",
}
for _brand_record in DEFAULT_BRAND_RECORDS:
    _brand_record.update(
        {
            "source": "Existing PhishGuard seed reference; operator verification required",
            "last_verified_at": None,
            "reference_status": "unverified_seed",
        }
    )
_DIGIT_CONFUSABLES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "8": "b"})
_DOT_VARIANTS = {"\u3002", "\uff0e", "\uff61"}
_BIDI_CONTROLS = {
    "\u061c", "\u200e", "\u200f", "\u202a", "\u202b", "\u202c",
    "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069",
}
_KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")
_KEY_POSITIONS = {
    char: (row_index, char_index + row_index * 0.45)
    for row_index, row in enumerate(_KEYBOARD_ROWS)
    for char_index, char in enumerate(row)
}


def _normalise_unicode_host(host: str) -> str:
    translated = "".join("." if char in _DOT_VARIANTS else char for char in host)
    return unicodedata.normalize("NFC", translated).strip(".").casefold()


def normalize_domain(domain: str) -> tuple[str, str]:
    """Return (Unicode NFC host, IDNA ASCII host); reject URL/path input."""
    candidate = _normalise_unicode_host(domain.strip())
    if not candidate or any(char in candidate for char in "/\\?#@"):
        raise ValueError("Provide a hostname only, without scheme, credentials, path, or query")
    try:
        ascii_host = idna.encode(candidate, uts46=True, std3_rules=True).decode("ascii").lower()
    except idna.IDNAError as exc:
        raise ValueError(f"Invalid IDNA hostname: {exc}") from exc
    if len(ascii_host) > 253:
        raise ValueError("Hostname exceeds the 253-character DNS limit")
    return candidate, ascii_host


def registered_domain(host: str) -> tuple[str, str, int]:
    """Return the registrable domain, suffix, and subdomain depth without network access."""
    try:
        ipaddress.ip_address(host)
        return host, "", 0
    except ValueError:
        pass
    labels = host.rstrip(".").split(".")
    if len(labels) <= 1:
        return host, "", 0
    if host.endswith(".test"):
        return ".".join(labels[-2:]), "test", max(0, len(labels) - 2)
    extracted = _TLD_EXTRACT(host)
    suffix = extracted.suffix
    if extracted.domain and suffix:
        reg_domain = f"{extracted.domain}.{suffix}"
        depth = len([label for label in extracted.subdomain.split(".") if label])
        return reg_domain, suffix, depth
    return ".".join(labels[-2:]), labels[-1], max(0, len(labels) - 2)


def _script(char: str) -> str:
    name = unicodedata.name(char, "")
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "DEVANAGARI", "TAMIL", "ARMENIAN", "GEORGIAN", "HIRAGANA", "KATAKANA", "HANGUL", "CJK"):
        if script in name:
            return script.title()
    return "Common"


def _skeleton(value: str) -> str:
    return "".join(_CONFUSABLES.get(char, char) for char in value.casefold())


def _levenshtein(left: str, right: str) -> int:
    if len(left) < len(right):
        left, right = right, left
    previous = list(range(len(right) + 1))
    for i, char_left in enumerate(left, 1):
        current = [i]
        for j, char_right in enumerate(right, 1):
            current.append(min(current[-1] + 1, previous[j] + 1, previous[j - 1] + (char_left != char_right)))
        previous = current
    return previous[-1]


def _damerau_levenshtein(left: str, right: str) -> int:
    rows = len(left) + 1
    columns = len(right) + 1
    distance = [[0] * columns for _ in range(rows)]
    for i in range(rows):
        distance[i][0] = i
    for j in range(columns):
        distance[0][j] = j
    for i in range(1, rows):
        for j in range(1, columns):
            cost = 0 if left[i - 1] == right[j - 1] else 1
            distance[i][j] = min(
                distance[i - 1][j] + 1,
                distance[i][j - 1] + 1,
                distance[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and left[i - 1] == right[j - 2] and left[i - 2] == right[j - 1]:
                distance[i][j] = min(distance[i][j], distance[i - 2][j - 2] + cost)
    return distance[-1][-1]


def _jaro_winkler(left: str, right: str) -> float:
    if left == right:
        return 1.0
    if not left or not right:
        return 0.0
    match_distance = max(len(left), len(right)) // 2 - 1
    match_distance = max(0, match_distance)
    left_matches = [False] * len(left)
    right_matches = [False] * len(right)
    matches = 0
    for i, char in enumerate(left):
        start = max(0, i - match_distance)
        end = min(i + match_distance + 1, len(right))
        for j in range(start, end):
            if not right_matches[j] and char == right[j]:
                left_matches[i] = right_matches[j] = True
                matches += 1
                break
    if not matches:
        return 0.0
    left_order = [left[i] for i, matched in enumerate(left_matches) if matched]
    right_order = [right[i] for i, matched in enumerate(right_matches) if matched]
    transpositions = sum(a != b for a, b in zip(left_order, right_order)) / 2
    jaro = (
        matches / len(left)
        + matches / len(right)
        + (matches - transpositions) / matches
    ) / 3
    prefix = 0
    for a, b in zip(left, right):
        if a != b or prefix == 4:
            break
        prefix += 1
    return jaro + prefix * 0.1 * (1 - jaro)


def _ngram_similarity(left: str, right: str, n: int = 2) -> float:
    left_grams = {left[i:i + n] for i in range(max(1, len(left) - n + 1))}
    right_grams = {right[i:i + n] for i in range(max(1, len(right) - n + 1))}
    if not left_grams or not right_grams:
        return 0.0
    return len(left_grams & right_grams) / len(left_grams | right_grams)


def _keyboard_neighbor_substitution(candidate: str, official: str) -> bool:
    if len(candidate) != len(official):
        return False
    mismatches = [(a, b) for a, b in zip(candidate, official) if a != b]
    if len(mismatches) != 1:
        return False
    first, second = mismatches[0]
    if first not in _KEY_POSITIONS or second not in _KEY_POSITIONS:
        return False
    row_a, col_a = _KEY_POSITIONS[first]
    row_b, col_b = _KEY_POSITIONS[second]
    return abs(row_a - row_b) <= 1 and abs(col_a - col_b) <= 1.5


def compare_domain_similarity(domain: str, brand_records: list[dict] | None = None) -> list[dict]:
    unicode_host, ascii_host = normalize_domain(domain)
    records = brand_records if brand_records is not None else DEFAULT_BRAND_RECORDS
    _, suffix, _ = registered_domain(ascii_host)
    suffix_label_count = len([s for s in suffix.split(".") if s]) if suffix else 0
    ascii_parts = ascii_host.split(".")
    unicode_parts = unicode_host.split(".")
    if suffix_label_count and len(ascii_parts) > suffix_label_count:
        ascii_parts = ascii_parts[:-suffix_label_count]
    if suffix_label_count and len(unicode_parts) > suffix_label_count:
        unicode_parts = unicode_parts[:-suffix_label_count]
    candidates = list(dict.fromkeys(
        [
            part for part in ascii_parts
            if part and not part.startswith("xn--") and part.casefold() not in PLACEHOLDER_HOST_LABELS
        ]
        + [
            part for part in unicode_parts
            if part and part.casefold() not in PLACEHOLDER_HOST_LABELS
        ]
    ))
    results = []
    for record in records:
        reference_domains = [record["official_domain"], *record.get("alternate_domains", [])]
        aliases = {
            re.sub(r"[^a-z0-9]", "", alias.lower())
            for alias in record.get("aliases", [record["brand"]])
        }
        official_labels = {
            re.sub(r"[^a-z0-9]", "", item.split(".")[0].lower())
            for item in reference_domains
        }
        references = aliases | official_labels
        best = {"similarity": 0.0, "algorithm": "none", "candidate_label": "", "reference_label": ""}
        for label in candidates:
            cleaned = re.sub(r"[^a-z0-9]", "", label.lower())
            variants = [
                (cleaned, "normalized_levenshtein"),
                (re.sub(r"[^a-z0-9]", "", _skeleton(label).translate(_DIGIT_CONFUSABLES)), "confusable_normalized_levenshtein"),
            ]
            for candidate, normalized_algorithm in variants:
                for reference in references:
                    maximum = max(len(candidate), len(reference), 1)
                    scores = [
                        (1 - _levenshtein(candidate, reference) / maximum, normalized_algorithm),
                        (1 - _damerau_levenshtein(candidate, reference) / maximum, "damerau_levenshtein"),
                        (_jaro_winkler(candidate, reference), "jaro_winkler"),
                        (_ngram_similarity(candidate, reference), "character_bigram_jaccard"),
                    ]
                    score, algorithm = max(scores, key=lambda result: result[0])
                    if score > best["similarity"]:
                        best = {
                            "similarity": score,
                            "algorithm": algorithm,
                            "candidate_label": label,
                            "reference_label": reference,
                        }
        if best["similarity"] >= 0.55:
            candidate_label = best["candidate_label"]
            reference_label = best["reference_label"]
            reasons = []
            if "-" in candidate_label and candidate_label.replace("-", "") == reference_label:
                reasons.append("Hyphen inserted into brand-like label.")
            if any(char.isdigit() for char in candidate_label) and _skeleton(candidate_label).translate(_DIGIT_CONFUSABLES) == reference_label:
                reasons.append("Digit substitution resembles a brand character.")
            if _keyboard_neighbor_substitution(candidate_label, reference_label):
                reasons.append("Single character is adjacent on a common QWERTY keyboard.")
            if len(candidate_label) > len(reference_label):
                reasons.append("One or more characters are inserted or repeated.")
            elif len(candidate_label) < len(reference_label):
                reasons.append("One or more brand characters are missing.")
            elif _damerau_levenshtein(candidate_label, reference_label) == 1 and _levenshtein(candidate_label, reference_label) > 1:
                reasons.append("Adjacent characters may be transposed.")
            elif candidate_label != reference_label and not reasons:
                reasons.append("One or more characters differ from the brand reference.")
            results.append(
                {
                    "brand": record["brand"],
                    "brand_key": record.get("key"),
                    "official_domain": record["official_domain"],
                    "submitted_registered_domain": registered_domain(ascii_host)[0],
                    "similarity": round(best["similarity"], 4),
                    "similarity_percent": round(best["similarity"] * 100, 1),
                    "algorithm": best["algorithm"],
                    "candidate_label": best["candidate_label"],
                    "reasons": reasons,
                    "reference_status": record.get("reference_status", "unverified_seed"),
                }
            )
    return sorted(results, key=lambda item: (-item["similarity"], item["brand"]))


def _brand_analysis(host: str, reg_domain: str, records: list[dict], unicode_host: str | None = None) -> dict:
    matches = []
    host_labels = host.split(".")
    for record in records:
        official_domains = [record["official_domain"], *record.get("alternate_domains", [])]
        official_set = {domain.lower().rstrip(".") for domain in official_domains}
        approved = {domain.lower().rstrip(".") for domain in record.get("approved_subdomains", [])}
        if host in official_set:
            status = "registered_domain_match"
        elif any(host == subdomain or host.endswith("." + subdomain) for subdomain in approved):
            status = "approved_subdomain_match"
        elif reg_domain in official_set:
            status = "unapproved_subdomain"
        else:
            status = None
        if status:
            matches.append(
                {
                    "brand": record["brand"],
                    "brand_key": record.get("key"),
                    "official_domain": record["official_domain"],
                    "submitted_registered_domain": reg_domain,
                    "match_type": status,
                    "category": record.get("category", "other"),
                    "source": record.get("source", "Bundled seed reference; verify before relying on it"),
                    "last_verified_at": record.get("last_verified_at"),
                    "reference_status": record.get("reference_status", "unverified_seed"),
                }
            )
    if matches:
        match = matches[0]
        if match["match_type"] == "unapproved_subdomain":
            return {
                "status": "unapproved_subdomain",
                "match": match,
                "similarity": None,
                "reasons": [
                    f"Hostname is under the configured {match['official_domain']} domain, "
                    "but this subdomain is not on the approved-subdomain list."
                ],
            }
        return {"status": "configured_reference_match", "match": match, "similarity": None, "reasons": []}

    similarity = compare_domain_similarity(unicode_host or host, records)
    best = similarity[0] if similarity else None
    all_host_labels = host_labels + ((unicode_host or "").split(".") if unicode_host else [])
    hostname_label_tokens = {
        token for label in all_host_labels for token in re.split(r"[^a-z0-9]+", _skeleton(label))
        if token
    }
    embedded = []
    for record in records:
        aliases = record.get("aliases", [record["brand"]])
        if any(re.sub(r"[^a-z0-9]", "", alias.lower()) in hostname_label_tokens for alias in aliases):
            embedded.append(record)
    chosen = embedded[0] if embedded else None
    if chosen:
        reason = (
            f"{chosen['brand']} appears in the hostname, but the registered domain is "
            f"{reg_domain}, not {chosen['official_domain']}."
        )
        return {
            "status": "brand_in_unrelated_domain",
            "match": {
                "brand": chosen["brand"],
                "brand_key": chosen.get("key"),
                "official_domain": chosen["official_domain"],
                "submitted_registered_domain": reg_domain,
                "match_type": "brand_keyword_not_domain_ownership",
                "category": chosen.get("category", "other"),
                "source": chosen.get("source", "Bundled seed reference; verify before relying on it"),
                "last_verified_at": chosen.get("last_verified_at"),
                "reference_status": chosen.get("reference_status", "unverified_seed"),
            },
            "similarity": best,
            "reasons": [reason],
        }
    if best and best["similarity"] >= 0.78:
        return {
            "status": "possible_lookalike",
            "match": best,
            "similarity": best,
            "reasons": [
                f"Hostname label '{best['candidate_label']}' resembles {best['brand']} "
                f"({best['similarity_percent']}%, {best['algorithm']}); ownership is not established."
            ],
        }
    return {"status": "no_configured_brand_match", "match": None, "similarity": best, "reasons": []}


def _risk_thresholds() -> tuple[int, int, int]:
    raw = os.getenv(
        "PHISHGUARD_URL_RISK_THRESHOLDS",
        os.getenv("PHISHGUARD_RISK_THRESHOLDS", "25,50,75"),
    )
    try:
        values = tuple(int(value.strip()) for value in raw.split(","))
    except ValueError:
        values = ()
    if len(values) != 3 or not (0 < values[0] < values[1] < values[2] <= 100):
        return 25, 50, 75
    return values  # type: ignore[return-value]


def _risk_band(score: int, thresholds: tuple[int, int, int]) -> str:
    low, high, critical = thresholds
    if score < low:
        return "LOW RISK"
    if score < high:
        return "MODERATE RISK"
    if score < critical:
        return "HIGH RISK"
    return "CRITICAL RISK"


def url_risk_policy(score: int, brand_match: dict | None = None) -> dict:
    thresholds = _risk_thresholds()
    band = _risk_band(max(0, min(100, int(score))), thresholds)
    if score >= thresholds[2]:
        verdict = "HIGH RISK"
    elif score >= thresholds[1]:
        verdict = "HIGH RISK"
    elif score >= thresholds[0]:
        verdict = "SUSPICIOUS"
    else:
        match = (brand_match or {}).get("match") or {}
        verified_reference = (
            (brand_match or {}).get("status") == "configured_reference_match"
            and match.get("last_verified_at")
            and match.get("reference_status") == "admin_attested"
        )
        verdict = "LIKELY LEGITIMATE" if verified_reference else "UNVERIFIED"
    return {
        "thresholds": list(thresholds),
        "band": band,
        "verdict": verdict,
        "confirmed_malicious": False,
    }


def _grouped_risk_score(signals: list[dict]) -> int:
    groups: dict[str, int] = {}
    for signal in signals:
        group = signal.get("group", signal["label"])
        groups[group] = max(groups.get(group, 0), signal["points"])
    return min(100, sum(groups.values()))


def _host_script_data(host: str) -> dict:
    scripts = sorted({_script(char) for char in host if char.isalpha()} - {"Common"})
    suspicious = [
        {"character": char, "codepoint": f"U+{ord(char):04X}", "name": unicodedata.name(char, "UNKNOWN")}
        for char in host if char in _CONFUSABLES
    ]
    return {
        "scripts": scripts,
        "mixed_scripts": len(scripts) > 1,
        "confusable_characters": suspicious,
        "bidi_control_characters": [
            {"character": char, "codepoint": f"U+{ord(char):04X}", "name": unicodedata.name(char, "UNKNOWN")}
            for char in host if char in _BIDI_CONTROLS
        ],
    }


def analyze_url_details(
    url: str,
    brand_records: list[dict] | None = None,
    *,
    check_db_intel: bool = True,
    db_session=None,
) -> dict:
    """Analyze URL text only; no DNS, HTTP, TLS, redirects, or browser activity occurs."""
    submitted = str(url).strip()
    candidate = submitted if "://" in submitted else f"http://{submitted}"
    signals: list[dict] = []

    def add(label: str, points: int, group: str) -> None:
        signals.append({"label": label, "points": points, "group": group})

    try:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        host_value = parsed.hostname or ""
        if not host_value:
            raise ValueError("URL must contain a hostname")
        if scheme not in {"http", "https"}:
            raise ValueError("Only http and https URL text can be analyzed")
        host_unicode = _normalise_unicode_host(host_value)
        try:
            ipaddress.ip_address(host_unicode.split("%", 1)[0])
            ascii_host = host_unicode
            idna_valid = True
        except ValueError:
            try:
                ascii_host = idna.encode(host_unicode, uts46=True, std3_rules=True).decode("ascii").lower()
                idna_valid = True
            except idna.IDNAError:
                ascii_host = ".".join(
                    label.encode("punycode").decode("ascii") if any(ord(char) > 127 for char in label) else label
                    for label in host_unicode.split(".")
                ).lower()
                idna_valid = False
        port = parsed.port
    except ValueError as exc:
        return {
            "input_url": submitted,
            "valid": False,
            "error": str(exc),
            "registered_domain": None,
            "signals": [{"label": f"Invalid URL structure: {exc}", "points": 30, "group": "url_structure"}],
            "active_checks": _not_checked(),
        }

    try:
        ipaddress.ip_address(ascii_host)
        is_ip = True
    except ValueError:
        is_ip = False
    reg_domain, suffix, subdomain_depth = registered_domain(ascii_host)
    if parsed.username is not None or parsed.password is not None:
        add("URL contains embedded credentials", 25, "host_obfuscation")
    if "@" in parsed.netloc:
        add("URL contains '@' (the host is the text after it)", 20, "host_obfuscation")
    if is_ip:
        add("Host is an IP address rather than a registered domain", 25, "host_obfuscation")
    if port is not None and port not in {80, 443}:
        add(f"Unusual destination port: {port}", 10, "transport")
    if scheme != "https":
        add("URL text uses HTTP rather than HTTPS", 5, "transport")
    if len(submitted) > 100:
        add(f"Long URL ({len(submitted)} characters)", 10, "url_structure")
    if len(ascii_host) > 50:
        add(f"Long hostname ({len(ascii_host)} characters)", 8, "url_structure")
    if subdomain_depth > 2:
        add(f"Deep subdomain nesting ({subdomain_depth} levels)", 10, "url_structure")
    if suffix and suffix.split(".")[-1] in RISKY_TLDS:
        add(f"Hostname uses a higher-risk TLD .{suffix}", 10, "url_structure")
    if len(parsed.path) > 120:
        add(f"Long URL path ({len(parsed.path)} characters)", 6, "url_structure")
    query_count = len(parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=2048))
    if query_count > 6:
        add(f"Many query parameters ({query_count})", 6, "url_structure")
    percent_encoded = re.findall(r"%[0-9a-fA-F]{2}", submitted)
    if len(percent_encoded) >= 5:
        add(f"Excessive percent encoding ({len(percent_encoded)} encoded bytes)", 10, "encoding")
    if re.search(r"%(?![0-9a-fA-F]{2})", submitted):
        add("Malformed percent-encoding sequence", 8, "encoding")
    if re.search(r"(?:^|[/._-])[0-9a-f]{12,}(?:$|[/._-])", ascii_host + parsed.path, re.IGNORECASE):
        add("Long hexadecimal-looking URL component", 5, "url_structure")
    if re.search(r"\.[a-z0-9]{2,5}\.(?:" + "|".join(UNSAFE_FILE_EXTENSIONS) + r")$", parsed.path, re.IGNORECASE):
        add("Potential double extension ending in an executable or script type", 15, "file_extension")
    elif re.search(r"\.(?:" + "|".join(UNSAFE_FILE_EXTENSIONS) + r")$", parsed.path, re.IGNORECASE):
        add("URL path ends in a potentially executable file type", 10, "file_extension")

    shortener = reg_domain.lower() in SHORTENER_DOMAINS
    if shortener:
        add(f"URL uses a known URL-shortening domain ({reg_domain}); destination not expanded", 10, "redirect")
    nested_redirects = []
    for key, value in parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=2048):
        if key.lower() in REDIRECT_KEYS and re.match(r"^(?:https?%3a|https?://)", value, re.IGNORECASE):
            nested_redirects.append({"parameter": key, "value": value[:300]})
    if nested_redirects:
        add("URL contains a nested redirect destination; it was not followed", 10, "redirect")

    dot_variants = [char for char in host_value if char in _DOT_VARIANTS]
    unicode_domain = host_unicode
    try:
        decoded = idna.decode(ascii_host.encode("ascii"), uts46=True)
        unicode_domain = unicodedata.normalize("NFC", decoded)
    except idna.IDNAError:
        pass
    raw_script_data = _host_script_data(host_value)
    idn_homograph = analyze_idn_homograph(host_value, unicode_domain, ascii_host)
    merged_confusables = idn_homograph["confusable_characters"] or raw_script_data["confusable_characters"]
    merged_bidi = idn_homograph["bidi_control_characters"] or raw_script_data["bidi_control_characters"]
    script_data = {
        "scripts": idn_homograph["scripts"] or raw_script_data["scripts"],
        "mixed_scripts": idn_homograph["mixed_scripts"] or raw_script_data["mixed_scripts"],
        "confusable_characters": merged_confusables,
        "bidi_control_characters": merged_bidi,
        "zero_width_characters": idn_homograph["zero_width_characters"],
        "latin_cyrillic_lookalike": idn_homograph["latin_cyrillic_lookalike"],
        "latin_greek_lookalike": idn_homograph["latin_greek_lookalike"],
        "nfkc_changed": idn_homograph["nfkc_changed"],
        "label_mixed_scripts": idn_homograph["label_mixed_scripts"],
        "reasons": idn_homograph["reasons"],
    }
    if ascii_host.startswith("xn--") or ".xn--" in ascii_host:
        add("Hostname contains IDNA/Punycode labels (not malicious by itself)", 5, "encoding")
    if script_data["mixed_scripts"]:
        add("Hostname mixes Unicode writing systems", 15, "encoding")
    if script_data["latin_cyrillic_lookalike"]:
        add("Latin/Cyrillic homograph look-alike characters detected in hostname", 65, "homograph_attack")
    if script_data["latin_greek_lookalike"]:
        add("Latin/Greek homograph look-alike characters detected in hostname", 65, "homograph_attack")
    if script_data["confusable_characters"] and not script_data["latin_cyrillic_lookalike"] and not script_data["latin_greek_lookalike"]:
        add("Visually confusable Unicode character(s) detected in hostname", 45, "homograph_attack")
    if script_data["bidi_control_characters"]:
        add("Bidirectional control character(s) detected in hostname", 20, "encoding")
    if script_data["zero_width_characters"]:
        add("Zero-width / invisible Unicode character(s) detected in hostname", 15, "encoding")
    if not idna_valid:
        add("Hostname fails IDNA validity checks", 20, "encoding")
    if dot_variants:
        add("Unicode dot variant(s) normalized as hostname separators", 8, "encoding")

    records = brand_records if brand_records is not None else DEFAULT_BRAND_RECORDS
    if is_ip:
        brand = {"status": "ip_address", "match": None, "similarity": None, "reasons": []}
    elif not idna_valid:
        brand = {"status": "invalid_idna", "match": None, "similarity": None, "reasons": []}
    else:
        brand = _brand_analysis(ascii_host, reg_domain, records, unicode_domain)
    if brand["status"] == "unapproved_subdomain":
        add(brand["reasons"][0], 5, "brand_identity")
    elif brand["status"] in {"brand_in_unrelated_domain", "possible_lookalike"}:
        best = brand.get("similarity") or {}
        if brand["status"] == "brand_in_unrelated_domain":
            points = 60
        else:
            sim_pct = float(best.get("similarity_percent") or 0)
            points = 60 if sim_pct >= 82 else 45
        add(
            brand["reasons"][0] if brand["reasons"] else f"Hostname resembles {best.get('brand')}",
            points,
            "brand_identity",
        )
    elif not is_ip and idna_valid and brand["status"] == "no_configured_brand_match":
        combo = detect_combo_squatting(ascii_host, reg_domain, records, idn_homograph["confusable_skeleton"])
        if combo:
            add(combo["reasons"][0], 60, "brand_identity")

    domain_intel = None
    if check_db_intel and not is_ip and idna_valid:
        try:
            domain_intel = assess_domain_intelligence(
                ascii_host,
                records,
                existing_brand_match=brand,
                db=db_session,
            )
            if domain_intel["database_matched"]:
                cls = domain_intel["classification"]
                src = domain_intel["dataset_source"]
                ver = domain_intel["verification_status"]
                if cls == "confirmed_phishing":
                    pts = 85 if ver == "verified" else 75
                    add(f"Confirmed phishing domain in {src} intelligence database ({ver})", pts, "domain_intelligence_db")
                elif cls in {"homograph", "combo_squatting", "brand_impersonation"}:
                    add(f"Domain flagged as {cls.replace('_', ' ')} in {src} intelligence database", 75, "domain_intelligence_db")
                elif cls == "typosquatting":
                    add(f"Domain flagged as typosquatting in {src} intelligence database", 65, "domain_intelligence_db")
                elif cls == "suspicious_unverified":
                    add(f"Domain listed as suspicious/unverified in {src} intelligence database", 35, "domain_intelligence_db")
        except Exception:
            domain_intel = None

    labels = [label for label in ascii_host.split(".") if label]
    suffix_extracted = _TLD_EXTRACT(ascii_host) if not is_ip else None
    domain_depth = subdomain_depth
    metrics = {
        "url_length": len(submitted),
        "domain_length": len(ascii_host),
        "registered_domain_length": len(reg_domain),
        "subdomain_count": domain_depth,
        "subdomain_depth": domain_depth,
        "dot_count": ascii_host.count("."),
        "hyphen_count": ascii_host.count("-"),
        "has_at_symbol": "@" in parsed.netloc,
        "is_ip_address": is_ip,
        "port": port,
        "is_nonstandard_port": port is not None and port not in {80, 443},
        "path_length": len(parsed.path),
        "query_parameter_count": query_count,
        "has_fragment": bool(parsed.fragment),
        "percent_encoded_count": len(percent_encoded),
        "contains_unicode_hostname": any(ord(char) > 127 for char in host_value),
        "contains_credentials": parsed.username is not None or parsed.password is not None,
        "uses_https": scheme == "https",
        "uses_shortener": shortener,
        "nested_redirect_parameter_count": len(nested_redirects),
        "label_count": len(labels),
        "suffix": suffix or (suffix_extracted.suffix if suffix_extracted else ""),
    }
    policy = url_risk_policy(_grouped_risk_score(signals), brand)
    if domain_intel and domain_intel.get("database_matched") and domain_intel.get("classification") == "confirmed_phishing":
        policy["confirmed_malicious"] = True
        policy["verdict"] = "HIGH RISK"
        policy["band"] = "CRITICAL RISK"
    elif domain_intel and domain_intel.get("database_matched") and domain_intel.get("classification") == "legitimate":
        if policy["verdict"] in {"UNVERIFIED", "LIKELY LEGITIMATE"}:
            policy["verdict"] = "GENUINE / SAFE"
            policy["database_baseline"] = "legitimate"

    return {
        "input_url": submitted,
        "valid": True,
        "scheme": scheme,
        "original_domain": host_value,
        "unicode_normalized_domain": unicode_domain,
        "ascii_punycode_domain": ascii_host,
        "registered_domain": reg_domain,
        "public_suffix": suffix,
        "structure": metrics,
        "idn": {
            **script_data,
            "idna_valid": idna_valid,
            "has_punycode": "xn--" in ascii_host,
            "unicode_dot_variants": [f"U+{ord(char):04X}" for char in dot_variants],
            "normalization": "UTS #46 / IDNA2008 + NFC/NFKC",
            "confusable_skeleton": confusable_skeleton(unicode_domain),
            "confusable_coverage": "Expanded Latin/Cyrillic/Greek/Armenian/Fullwidth confusable table",
        },
        "brand_match": brand,
        "similar_domains": [] if is_ip or not idna_valid else compare_domain_similarity(ascii_host, records)[:5],
        "domain_intelligence": domain_intel,
        "signals": signals,
        "active_checks": _not_checked(),
        "risk_policy": policy,
    }


def _not_checked() -> dict:
    reason = "Disabled in this safe passive scanner; no network request or browser activity was made."
    return {
        "rdap": {"status": "not_checked", "reason": reason},
        "dns": {"status": "not_checked", "reason": reason},
        "tls": {"status": "not_checked", "reason": reason},
        "redirects": {"status": "not_checked", "reason": reason},
        "website_behavior": {"status": "not_checked", "reason": reason},
        "threat_intelligence": {
            "status": "not_configured",
            "providers": {
                name: {"status": "not_configured"}
                for name in ("Google Safe Browsing", "VirusTotal", "PhishTank", "OpenPhish")
            },
            "reason": "No provider API keys/connectors are configured; no result is treated as clean.",
        },
    }


def analyze_url(url: str) -> list[dict]:
    """Backward-compatible explainable signal interface used by existing callers."""
    return [
        {"label": signal["label"], "points": signal["points"]}
        for signal in analyze_url_details(url)["signals"]
    ]


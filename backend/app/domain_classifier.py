"""Domain normalization, Public Suffix List parsing, IDN homograph analysis, and attack classification.

This module operates purely on domain/URL strings and local reference records.
It never performs DNS lookups, HTTP requests, or browser connections.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit

import idna
import tldextract

VALID_CLASSIFICATIONS = frozenset(
    {
        "legitimate",
        "typosquatting",
        "homograph",
        "combo_squatting",
        "brand_impersonation",
        "confirmed_phishing",
        "suspicious_unverified",
    }
)

RISK_LEVELS = ("Low", "Medium", "High", "Critical")

_TLD_PUBLIC = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=False)
_TLD_PRIVATE = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

_DOT_VARIANTS = {"\u3002", "\uff0e", "\uff61"}
_BIDI_CONTROLS = {
    "\u061c", "\u200e", "\u200f", "\u202a", "\u202b", "\u202c",
    "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069",
}
_ZERO_WIDTH_CHARS = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}

# Curated confusable table covering Cyrillic, Greek, Armenian, IPA, and fullwidth look-alikes.
CONFUSABLE_MAP: dict[str, str] = {
    # Cyrillic -> Latin
    "а": "a", "А": "a",
    "в": "b", "В": "b",
    "с": "c", "С": "c",
    "ԁ": "d", "Ԁ": "d",
    "е": "e", "Е": "e", "ё": "e", "Ё": "e", "є": "e",
    "ғ": "f",
    "ɡ": "g", "Ԍ": "g",
    "һ": "h", "Н": "h", "н": "h",
    "і": "i", "І": "i", "ї": "i", "ӏ": "l", "Ӏ": "l",
    "ј": "j", "Ј": "j",
    "к": "k", "К": "k", "қ": "k",
    "м": "m", "М": "m",
    "п": "n", "ո": "n",
    "о": "o", "О": "o", "ө": "o", "Ө": "o",
    "р": "p", "Р": "p",
    "ԛ": "q",
    "г": "r",
    "ѕ": "s", "Ѕ": "s",
    "т": "t", "Т": "t",
    "у": "y", "У": "y", "ү": "y",
    "ѵ": "v", "Ѵ": "v",
    "ԝ": "w", "Ԝ": "w",
    "х": "x", "Х": "x",
    "з": "3",
    # Greek -> Latin
    "α": "a", "Α": "a",
    "β": "b", "Β": "b",
    "ε": "e", "Ε": "e",
    "ζ": "z", "Ζ": "z",
    "η": "n", "Η": "h",
    "ι": "i", "Ι": "i",
    "κ": "k", "Κ": "k",
    "μ": "u", "Μ": "m",
    "ν": "v", "Ν": "n",
    "ο": "o", "Ο": "o",
    "ρ": "p", "Ρ": "p",
    "ϲ": "c", "Ϲ": "c", "ς": "c",
    "τ": "t", "Τ": "t",
    "υ": "u", "Υ": "y",
    "χ": "x", "Χ": "x",
    # Armenian / Latin extended / IPA / Fullwidth
    "օ": "o", "ɑ": "a", "ı": "i", "ⅼ": "l", "ⅰ": "i", "ⅴ": "v", "ⅹ": "x",
    "０": "0", "１": "1", "２": "2", "３": "3", "４": "4",
    "５": "5", "６": "6", "７": "7", "８": "8", "９": "9",
    "ａ": "a", "ｂ": "b", "ｃ": "c", "ｄ": "d", "ｅ": "e", "ｆ": "f",
    "ｇ": "g", "ｈ": "h", "ｉ": "i", "ｊ": "j", "ｋ": "k", "ｌ": "l",
    "ｍ": "m", "ｎ": "n", "ｏ": "o", "ｐ": "p", "ｑ": "q", "ｒ": "r",
    "ｓ": "s", "ｔ": "t", "ｕ": "u", "ｖ": "v", "ｗ": "w", "ｘ": "x",
    "ｙ": "y", "ｚ": "z",
}

_DIGIT_CONFUSABLES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "8": "b"})

COMBO_SQUATTING_TOKENS = frozenset(
    {
        "login", "signin", "sign", "verify", "verification", "secure", "security",
        "update", "support", "account", "accounts", "kyc", "pay", "payment",
        "payments", "auth", "authenticate", "portal", "online", "banking", "bank",
        "wallet", "confirm", "billing", "invoice", "help", "helpdesk", "service",
        "services", "official", "app", "web", "mail", "recover", "recovery",
        "reset", "unlock", "alert", "notice", "customs", "parcel", "delivery",
        "track", "tracking", "claim", "refund", "reward", "offer", "cloud",
        "sso", "id", "admin", "panel", "dashboard", "client", "customer",
        "mobile", "netbanking", "card", "check", "validate", "protection",
    }
)

_KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")
_KEY_POSITIONS = {
    char: (row_index, char_index + row_index * 0.45)
    for row_index, row in enumerate(_KEYBOARD_ROWS)
    for char_index, char in enumerate(row)
}


def risk_level_from_score(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def extract_hostname(raw_input: str) -> str:
    """Extract a clean hostname from either a URL or bare domain string."""
    text = (raw_input or "").strip()
    if not text:
        raise ValueError("Empty domain or URL")
    if "://" in text or text.startswith("//"):
        candidate = f"https:{text}" if text.startswith("//") else text
        parsed = urlsplit(candidate)
        host = parsed.hostname or ""
    elif any(ch in text for ch in "/?#"):
        parsed = urlsplit(f"https://{text}")
        host = parsed.hostname or ""
    else:
        host = text.split("@")[-1]
        if host.count(":") == 1 and not host.startswith("["):
            maybe_host, maybe_port = host.rsplit(":", 1)
            if maybe_port.isdigit():
                host = maybe_host
        elif host.startswith("[") and "]" in host:
            host = host[1 : host.index("]")]
    host = "".join("." if c in _DOT_VARIANTS else c for c in host)
    host = unicodedata.normalize("NFC", host).strip().strip(".").casefold()
    if not host:
        raise ValueError("No hostname found in input")
    return host


def is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return True
    except ValueError:
        return False


def extract_registrable_domain(ascii_host: str) -> dict[str, object]:
    """Use the offline Public Suffix List to separate registrable domain from subdomains."""
    clean = ascii_host.strip().strip(".").lower()
    if not clean:
        return {
            "registrable_domain": "",
            "registrable_domain_private": "",
            "public_suffix": "",
            "subdomain": "",
            "subdomain_depth": 0,
            "is_shared_hosting_suffix": False,
        }
    if is_ip_host(clean):
        return {
            "registrable_domain": clean,
            "registrable_domain_private": clean,
            "public_suffix": "",
            "subdomain": "",
            "subdomain_depth": 0,
            "is_shared_hosting_suffix": False,
        }
    labels = [lbl for lbl in clean.split(".") if lbl]
    if len(labels) <= 1:
        return {
            "registrable_domain": clean,
            "registrable_domain_private": clean,
            "public_suffix": "",
            "subdomain": "",
            "subdomain_depth": 0,
            "is_shared_hosting_suffix": False,
        }
    if clean.endswith(".test"):
        reg = ".".join(labels[-2:])
        sub = ".".join(labels[:-2])
        return {
            "registrable_domain": reg,
            "registrable_domain_private": reg,
            "public_suffix": "test",
            "subdomain": sub,
            "subdomain_depth": len(labels[:-2]),
            "is_shared_hosting_suffix": False,
        }
    pub = _TLD_PUBLIC(clean)
    priv = _TLD_PRIVATE(clean)
    pub_reg = pub.top_domain_under_public_suffix or ".".join(labels[-2:])
    priv_reg = priv.top_domain_under_public_suffix or pub_reg
    suffix = pub.suffix or labels[-1]
    sub = pub.subdomain or ""
    depth = len([s for s in sub.split(".") if s])
    return {
        "registrable_domain": pub_reg,
        "registrable_domain_private": priv_reg,
        "public_suffix": suffix,
        "subdomain": sub,
        "subdomain_depth": depth,
        "is_shared_hosting_suffix": bool(priv_reg and pub_reg and priv_reg != pub_reg),
    }


def normalize_domain_full(raw_input: str) -> dict[str, object]:
    """Normalize a domain or URL into Unicode NFC/NFKC, IDNA ASCII Punycode, and PSL parts."""
    host_raw = extract_hostname(raw_input)
    if is_ip_host(host_raw):
        return {
            "submitted": raw_input.strip(),
            "hostname": host_raw,
            "unicode_domain": host_raw,
            "nfkc_domain": host_raw,
            "normalized_domain": host_raw,
            "idna_valid": True,
            "is_ip": True,
            "has_punycode": False,
            **extract_registrable_domain(host_raw),
        }

    if any(ch in host_raw for ch in "/\\?#@ \t\r\n"):
        raise ValueError("Invalid characters in hostname")

    nfkc_host = unicodedata.normalize("NFKC", host_raw).casefold()
    idna_valid = True
    try:
        ascii_host = idna.encode(host_raw, uts46=True, std3_rules=True).decode("ascii").lower()
    except idna.IDNAError:
        idna_valid = False
        ascii_host = ".".join(
            lbl.encode("punycode").decode("ascii") if any(ord(c) > 127 for c in lbl) else lbl
            for lbl in host_raw.split(".")
        ).lower()

    if len(ascii_host) > 253:
        raise ValueError("Hostname exceeds 253-character DNS limit")

    unicode_host = host_raw
    try:
        decoded = idna.decode(ascii_host.encode("ascii"), uts46=True)
        unicode_host = unicodedata.normalize("NFC", decoded).casefold()
    except idna.IDNAError:
        pass

    psl = extract_registrable_domain(ascii_host)
    return {
        "submitted": raw_input.strip(),
        "hostname": host_raw,
        "unicode_domain": unicode_host,
        "nfkc_domain": unicodedata.normalize("NFKC", unicode_host).casefold(),
        "normalized_domain": ascii_host,
        "idna_valid": idna_valid,
        "is_ip": False,
        "has_punycode": ascii_host.startswith("xn--") or ".xn--" in ascii_host,
        **psl,
    }


def _char_script(char: str) -> str:
    name = unicodedata.name(char, "")
    for script in (
        "LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "DEVANAGARI",
        "TAMIL", "ARMENIAN", "GEORGIAN", "HIRAGANA", "KATAKANA", "HANGUL", "CJK",
    ):
        if script in name:
            return script.title()
    return "Common"


def confusable_skeleton(value: str) -> str:
    nfkc = unicodedata.normalize("NFKC", value).casefold()
    return "".join(CONFUSABLE_MAP.get(ch, ch) for ch in nfkc)


def analyze_idn_homograph(host_or_punycode: str, unicode_domain: str | None = None, ascii_domain: str | None = None) -> dict:
    """Perform IDN, Punycode, Unicode normalization, mixed-script, and confusable analysis."""
    if unicode_domain is None or ascii_domain is None:
        norm = normalize_domain_full(host_or_punycode)
        unicode_domain = str(norm["unicode_domain"])
        ascii_domain = str(norm["normalized_domain"])
        nfkc_domain = str(norm["nfkc_domain"])
        idna_valid = bool(norm["idna_valid"])
        has_punycode = bool(norm["has_punycode"])
    else:
        nfkc_domain = unicodedata.normalize("NFKC", unicode_domain).casefold()
        idna_valid = True
        has_punycode = ascii_domain.startswith("xn--") or ".xn--" in ascii_domain

    scripts_overall = sorted({_char_script(ch) for ch in unicode_domain if ch.isalpha()} - {"Common"})
    label_mixed_scripts: list[dict] = []
    confusable_chars: list[dict] = []
    bidi_chars: list[dict] = []
    zero_width_chars: list[dict] = []

    for label_index, label in enumerate(unicode_domain.split(".")):
        label_scripts = sorted({_char_script(ch) for ch in label if ch.isalpha()} - {"Common"})
        if len(label_scripts) > 1:
            label_mixed_scripts.append(
                {
                    "label": label,
                    "label_index": label_index,
                    "scripts": label_scripts,
                    "reason": f"Label '{label}' mixes {' and '.join(label_scripts)} scripts.",
                }
            )
        for pos, ch in enumerate(label):
            if ch in CONFUSABLE_MAP:
                script = _char_script(ch)
                target = CONFUSABLE_MAP[ch]
                uname = unicodedata.name(ch, "UNKNOWN")
                confusable_chars.append(
                    {
                        "character": ch,
                        "codepoint": f"U+{ord(ch):04X}",
                        "name": uname,
                        "script": script,
                        "maps_to": target,
                        "label": label,
                        "position": pos,
                        "reason": f"{script} character '{ch}' ({f'U+{ord(ch):04X}'}, {uname}) mimics ASCII '{target}'.",
                    }
                )
            if ch in _BIDI_CONTROLS:
                bidi_chars.append(
                    {
                        "character": ch,
                        "codepoint": f"U+{ord(ch):04X}",
                        "name": unicodedata.name(ch, "UNKNOWN"),
                        "label": label,
                        "position": pos,
                    }
                )
            if ch in _ZERO_WIDTH_CHARS:
                zero_width_chars.append(
                    {
                        "character": ch,
                        "codepoint": f"U+{ord(ch):04X}",
                        "name": unicodedata.name(ch, "UNKNOWN"),
                        "label": label,
                        "position": pos,
                    }
                )

    has_latin = "Latin" in scripts_overall
    has_cyrillic = "Cyrillic" in scripts_overall
    has_greek = "Greek" in scripts_overall
    latin_cyrillic_lookalike = (has_latin and has_cyrillic) or (
        has_cyrillic and any(item["script"] == "Cyrillic" for item in confusable_chars)
    )
    latin_greek_lookalike = (has_latin and has_greek) or (
        has_greek and any(item["script"] == "Greek" for item in confusable_chars)
    )

    reasons: list[str] = []
    if has_punycode:
        reasons.append(f"Punycode domain '{ascii_domain}' decodes to Unicode '{unicode_domain}'.")
    if unicode_domain != nfkc_domain:
        reasons.append(f"NFKC normalization alters domain form from '{unicode_domain}' to '{nfkc_domain}'.")
    if len(scripts_overall) > 1:
        reasons.append(f"Hostname mixes multiple scripts: {', '.join(scripts_overall)}.")
    if latin_cyrillic_lookalike:
        reasons.append("Latin/Cyrillic look-alike characters detected in hostname.")
    if latin_greek_lookalike:
        reasons.append("Latin/Greek look-alike characters detected in hostname.")
    for item in confusable_chars[:6]:
        if item["reason"] not in reasons:
            reasons.append(item["reason"])
    if bidi_chars:
        reasons.append("Bidirectional control characters detected in hostname.")
    if zero_width_chars:
        reasons.append("Zero-width / invisible Unicode characters detected in hostname.")

    skeleton = confusable_skeleton(unicode_domain)
    is_homograph_attack = bool(
        bidi_chars
        or zero_width_chars
        or label_mixed_scripts
        or latin_cyrillic_lookalike
        or latin_greek_lookalike
        or (confusable_chars and skeleton != unicode_domain)
    )

    return {
        "unicode_domain": unicode_domain,
        "nfkc_domain": nfkc_domain,
        "ascii_punycode_domain": ascii_domain,
        "idna_valid": idna_valid,
        "has_punycode": has_punycode,
        "nfkc_changed": unicode_domain != nfkc_domain,
        "scripts": scripts_overall,
        "mixed_scripts": len(scripts_overall) > 1 or bool(label_mixed_scripts),
        "label_mixed_scripts": label_mixed_scripts,
        "latin_cyrillic_lookalike": latin_cyrillic_lookalike,
        "latin_greek_lookalike": latin_greek_lookalike,
        "confusable_characters": confusable_chars,
        "bidi_control_characters": bidi_chars,
        "zero_width_characters": zero_width_chars,
        "confusable_skeleton": skeleton,
        "is_homograph_suspicious": is_homograph_attack,
        "reasons": reasons,
    }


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
    match_distance = max(0, max(len(left), len(right)) // 2 - 1)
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
    left_order = [left[i] for i, m in enumerate(left_matches) if m]
    right_order = [right[i] for i, m in enumerate(right_matches) if m]
    transpositions = sum(a != b for a, b in zip(left_order, right_order)) / 2
    jaro = (matches / len(left) + matches / len(right) + (matches - transpositions) / matches) / 3
    prefix = 0
    for a, b in zip(left, right):
        if a != b or prefix == 4:
            break
        prefix += 1
    return jaro + prefix * 0.1 * (1 - jaro)


def _keyboard_neighbor(candidate: str, official: str) -> bool:
    if len(candidate) != len(official):
        return False
    mismatches = [(a, b) for a, b in zip(candidate, official) if a != b]
    if len(mismatches) != 1:
        return False
    first, second = mismatches[0]
    if first not in _KEY_POSITIONS or second not in _KEY_POSITIONS:
        return False
    ra, ca = _KEY_POSITIONS[first]
    rb, cb = _KEY_POSITIONS[second]
    return abs(ra - rb) <= 1 and abs(ca - cb) <= 1.5


def detect_combo_squatting(
    ascii_host: str,
    reg_domain: str,
    brand_records: list[dict],
    skeleton_host: str | None = None,
) -> dict | None:
    """Detect combo-squatting where a brand name is paired with suspicious prefix/suffix tokens."""
    host_to_scan = (skeleton_host or ascii_host).lower()
    reg_lower = reg_domain.lower()
    reg_sld = reg_lower.split(".", 1)[0]
    reg_tokens = [tok for tok in re.split(r"[^a-z0-9]+", reg_sld) if tok]
    all_tokens = [tok for tok in re.split(r"[^a-z0-9]+", host_to_scan) if tok]

    for record in brand_records:
        official_domains = {
            d.lower().rstrip(".")
            for d in [record["official_domain"], *record.get("alternate_domains", [])]
            if d
        }
        if reg_lower in official_domains:
            continue

        aliases = sorted(
            {
                re.sub(r"[^a-z0-9]", "", str(a).lower())
                for a in record.get("aliases", [record["brand"]])
                if len(re.sub(r"[^a-z0-9]", "", str(a).lower())) >= 3
            },
            key=len,
            reverse=True,
        )
        for alias in aliases:
            # Check registrable domain second-level label for brand + extra keyword/hyphen
            matched_in_reg = alias in reg_sld and reg_sld != alias
            matched_token = alias in reg_tokens
            if not matched_in_reg and not matched_token:
                continue
            remainder = reg_sld.replace(alias, "")
            suspicious_hits = sorted(
                {tok for tok in (*reg_tokens, *all_tokens) if tok in COMBO_SQUATTING_TOKENS and tok != alias}
            )
            # Also detect glued prefix/suffix tokens inside reg_sld (e.g. paypalverify, securepaypal)
            for kw in COMBO_SQUATTING_TOKENS:
                if kw != alias and len(kw) >= 3 and kw in remainder and kw not in suspicious_hits:
                    suspicious_hits.append(kw)
            suspicious_hits = sorted(set(suspicious_hits))
            if suspicious_hits or ("-" in reg_sld and matched_token and len(reg_tokens) >= 2):
                reasons = [
                    f"Registrable domain '{reg_domain}' combines '{alias}' ({record['brand']}) "
                    + (
                        f"with suspicious token(s): {', '.join(suspicious_hits)}."
                        if suspicious_hits
                        else "with additional hyphenated label segments."
                    )
                ]
                return {
                    "brand": record["brand"],
                    "brand_key": record.get("key"),
                    "official_domain": record["official_domain"],
                    "alias_matched": alias,
                    "suspicious_tokens": suspicious_hits,
                    "reasons": reasons,
                }
    return None


def classify_domain_heuristically(
    raw_input: str,
    brand_records: list[dict],
    existing_brand_match: dict | None = None,
) -> dict:
    """Classify a domain/URL using normalization, PSL, IDN homograph, combo-squatting, and typo rules.

    Never marks unknown/unusual domains as confirmed_phishing.
    """
    norm = normalize_domain_full(raw_input)
    ascii_host = str(norm["normalized_domain"])
    unicode_host = str(norm["unicode_domain"])
    reg_domain = str(norm["registrable_domain"])
    idn_info = analyze_idn_homograph(ascii_host, unicode_host, ascii_host)
    skeleton = str(idn_info["confusable_skeleton"])

    # 1. Check official brand ownership first
    if existing_brand_match and existing_brand_match.get("status") == "configured_reference_match":
        match = existing_brand_match.get("match") or {}
        return {
            "classification": "legitimate",
            "attack_technique": "official_brand_domain",
            "risk_level": "Low",
            "brand_name": match.get("brand"),
            "legitimate_domain": match.get("official_domain"),
            "reasons": ["Matches configured official brand domain reference."],
            "idn": idn_info,
            "norm": norm,
        }

    # 2. Homograph check (mixed-script / confusables / Punycode lookalike)
    if idn_info["is_homograph_suspicious"]:
        skel_tokens = {tok for tok in re.split(r"[^a-z0-9]+", skeleton) if tok}
        matched_brand = None
        for record in brand_records:
            aliases = {
                re.sub(r"[^a-z0-9]", "", str(a).lower())
                for a in record.get("aliases", [record["brand"]])
            }
            if aliases & skel_tokens:
                matched_brand = record
                break
        reasons = list(idn_info["reasons"])
        if matched_brand:
            reasons.append(
                f"Confusable skeleton '{skeleton}' targets brand '{matched_brand['brand']}' ({matched_brand['official_domain']})."
            )
        return {
            "classification": "homograph",
            "attack_technique": "idn_homograph",
            "risk_level": "Critical" if matched_brand else "High",
            "brand_name": matched_brand["brand"] if matched_brand else None,
            "legitimate_domain": matched_brand["official_domain"] if matched_brand else None,
            "reasons": reasons or ["Unicode homograph / confusable character indicators detected."],
            "idn": idn_info,
            "norm": norm,
        }

    # 3. Combo-squatting check (brand + suspicious prefix/suffix in registrable domain)
    combo = detect_combo_squatting(ascii_host, reg_domain, brand_records, skeleton)
    if combo:
        return {
            "classification": "combo_squatting",
            "attack_technique": "combo_squatting",
            "risk_level": "High",
            "brand_name": combo["brand"],
            "legitimate_domain": combo["official_domain"],
            "suspicious_tokens": combo["suspicious_tokens"],
            "reasons": combo["reasons"],
            "idn": idn_info,
            "norm": norm,
        }

    # 4. Brand impersonation in subdomain / unrelated registered domain
    if existing_brand_match and existing_brand_match.get("status") == "brand_in_unrelated_domain":
        match = existing_brand_match.get("match") or {}
        return {
            "classification": "brand_impersonation",
            "attack_technique": "brand_in_subdomain_or_path_host",
            "risk_level": "High",
            "brand_name": match.get("brand"),
            "legitimate_domain": match.get("official_domain"),
            "reasons": existing_brand_match.get("reasons") or ["Brand keyword appears in unrelated registered domain."],
            "idn": idn_info,
            "norm": norm,
        }

    # 5. Typosquatting similarity check against known brands
    if existing_brand_match and existing_brand_match.get("status") == "possible_lookalike":
        sim = existing_brand_match.get("similarity") or {}
        return {
            "classification": "typosquatting",
            "attack_technique": sim.get("algorithm") or "string_similarity",
            "risk_level": "High" if (sim.get("similarity_percent") or 0) >= 85 else "Medium",
            "brand_name": sim.get("brand"),
            "legitimate_domain": sim.get("official_domain"),
            "reasons": existing_brand_match.get("reasons") or ["Domain closely resembles a known brand domain."],
            "idn": idn_info,
            "norm": norm,
        }

    # Lightweight standalone typosquatting check when caller did not pass existing_brand_match
    if existing_brand_match is None and not norm["is_ip"]:
        reg_sld = reg_domain.split(".", 1)[0].lower()
        cleaned_sld = re.sub(r"[^a-z0-9]", "", reg_sld)
        trans_sld = re.sub(r"[^a-z0-9]", "", confusable_skeleton(reg_sld).translate(_DIGIT_CONFUSABLES))
        best_sim = None
        for record in brand_records:
            official_set = {
                d.lower().rstrip(".")
                for d in [record["official_domain"], *record.get("alternate_domains", [])]
                if d
            }
            if reg_domain.lower() in official_set:
                return {
                    "classification": "legitimate",
                    "attack_technique": "official_brand_domain",
                    "risk_level": "Low",
                    "brand_name": record["brand"],
                    "legitimate_domain": record["official_domain"],
                    "reasons": ["Matches configured official brand domain reference."],
                    "idn": idn_info,
                    "norm": norm,
                }
            refs = {
                re.sub(r"[^a-z0-9]", "", str(a).lower())
                for a in [*record.get("aliases", [record["brand"]]), record["official_domain"].split(".")[0]]
                if len(re.sub(r"[^a-z0-9]", "", str(a).lower())) >= 4
            }
            for cand in (cleaned_sld, trans_sld):
                if not cand:
                    continue
                for ref in refs:
                    if cand == cleaned_sld and cand == ref and reg_domain.lower() not in official_set:
                        return {
                            "classification": "brand_impersonation",
                            "attack_technique": "brand_tld_impersonation",
                            "risk_level": "High",
                            "brand_name": record["brand"],
                            "legitimate_domain": record["official_domain"],
                            "reasons": [
                                f"Domain '{reg_domain}' uses brand name '{ref}' on a non-official domain/TLD."
                            ],
                            "idn": idn_info,
                            "norm": norm,
                        }
                    dist = _damerau_levenshtein(cand, ref)
                    sim = max(1 - dist / max(len(cand), len(ref), 1), _jaro_winkler(cand, ref))
                    if (dist <= 2 and len(ref) >= 5 and sim >= 0.78) or sim >= 0.85:
                        if best_sim is None or sim > best_sim["sim"]:
                            best_sim = {
                                "sim": sim,
                                "record": record,
                                "ref": ref,
                                "keyboard": _keyboard_neighbor(cand, ref),
                            }
        if best_sim:
            rec = best_sim["record"]
            return {
                "classification": "typosquatting",
                "attack_technique": "keyboard_neighbor" if best_sim["keyboard"] else "damerau_levenshtein",
                "risk_level": "High" if best_sim["sim"] >= 0.85 else "Medium",
                "brand_name": rec["brand"],
                "legitimate_domain": rec["official_domain"],
                "reasons": [
                    f"Domain '{reg_domain}' resembles '{rec['official_domain']}' ({round(best_sim['sim'] * 100, 1)}% similarity)."
                ],
                "idn": idn_info,
                "norm": norm,
            }

    return {
        "classification": "suspicious_unverified",
        "attack_technique": "unverified_domain",
        "risk_level": "Low",
        "brand_name": None,
        "legitimate_domain": None,
        "reasons": ["Domain was not matched in local intelligence databases; heuristic risk only."],
        "idn": idn_info,
        "norm": norm,
    }

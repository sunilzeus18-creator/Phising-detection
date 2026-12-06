"""Domain intelligence database queries, risk assessment, search, stats, and CSV export."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterator
from datetime import datetime, timezone

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session as OrmSession

from .domain_classifier import (
    VALID_CLASSIFICATIONS,
    classify_domain_heuristically,
    normalize_domain_full,
    risk_level_from_score,
)
from .storage import DomainIntelligence, DatasetImportRun, Session as DefaultSession

# Common shared hosting / shortener / cloud platforms where subdomains belong to arbitrary users,
# not the platform operator, even if not in the PSL private section.
SHARED_PLATFORM_DOMAINS = frozenset(
    {
        "github.io",
        "gitlab.io",
        "workers.dev",
        "pages.dev",
        "web.app",
        "firebaseapp.com",
        "herokuapp.com",
        "netlify.app",
        "vercel.app",
        "blogspot.com",
        "wordpress.com",
        "weebly.com",
        "wixsite.com",
        "squarespace.com",
        "sites.google.com",
        "docs.google.com",
        "drive.google.com",
        "forms.gle",
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "rebrand.ly",
        "ngrok.io",
        "ngrok-free.app",
        "duckdns.org",
        "s3.amazonaws.com",
        "azurewebsites.net",
        "cloudfront.net",
        "glitch.me",
        "replit.dev",
        "trycloudflare.com",
        "r2.dev",
        "padlet.com",
        "qrco.de",
    }
)


def _row_to_dict(row: DomainIntelligence) -> dict:
    evidence_items: list[str] = []
    if row.evidence:
        try:
            parsed = json.loads(row.evidence)
            if isinstance(parsed, list):
                evidence_items = [str(item) for item in parsed]
            else:
                evidence_items = [str(row.evidence)]
        except ValueError:
            evidence_items = [row.evidence]
    return {
        "id": row.id,
        "domain": row.domain,
        "normalized_domain": row.normalized_domain,
        "registrable_domain": row.registrable_domain,
        "unicode_domain": row.unicode_domain,
        "brand_name": row.brand_name,
        "legitimate_domain": row.legitimate_domain,
        "classification": row.classification,
        "attack_technique": row.attack_technique,
        "risk_level": row.risk_level,
        "source": row.source,
        "source_reference": row.source_reference,
        "original_label": row.original_label,
        "verification_status": row.verification_status,
        "evidence": evidence_items,
        "first_seen": row.first_seen.isoformat() if row.first_seen else None,
        "last_seen": row.last_seen.isoformat() if row.last_seen else None,
        "imported_at": row.imported_at.isoformat() if row.imported_at else None,
    }


def _find_db_match(db: OrmSession, norm: dict[str, object]) -> tuple[dict | None, str | None]:
    normalized = str(norm["normalized_domain"])
    reg_pub = str(norm["registrable_domain"] or "")
    reg_priv = str(norm["registrable_domain_private"] or "")
    is_shared = bool(norm["is_shared_hosting_suffix"]) or (reg_pub in SHARED_PLATFORM_DOMAINS)

    # 1. Exact hostname / domain match
    exact = db.scalar(
        select(DomainIntelligence).where(DomainIntelligence.normalized_domain == normalized)
    )
    if exact is not None:
        return _row_to_dict(exact), "exact_domain_match"

    # 2. Private-PSL registrable match (e.g., sub.user.github.io -> user.github.io)
    if reg_priv and reg_priv != normalized:
        priv_match = db.scalar(
            select(DomainIntelligence).where(DomainIntelligence.normalized_domain == reg_priv)
        )
        if priv_match is not None:
            return _row_to_dict(priv_match), "registrable_domain_match"

    # 3. Standard PSL registrable domain match (only if not a shared hosting platform)
    if reg_pub and reg_pub != normalized and not is_shared:
        reg_match = db.scalar(
            select(DomainIntelligence).where(DomainIntelligence.normalized_domain == reg_pub)
        )
        if reg_match is not None:
            return _row_to_dict(reg_match), "registrable_domain_match"

    return None, None


def assess_domain_intelligence(
    raw_input: str,
    brand_records: list[dict],
    existing_brand_match: dict | None = None,
    db: OrmSession | None = None,
) -> dict:
    """Assess a domain/URL against the domain_intelligence DB and local heuristic detectors.

    Clearly distinguishes database-backed findings from heuristic predictions.
    """
    norm = normalize_domain_full(raw_input)
    heuristic = classify_domain_heuristically(raw_input, brand_records, existing_brand_match)

    db_match: dict | None = None
    match_scope: str | None = None
    if db is not None:
        db_match, match_scope = _find_db_match(db, norm)
    else:
        try:
            with DefaultSession() as session:
                db_match, match_scope = _find_db_match(session, norm)
        except Exception:
            db_match, match_scope = None, None

    heuristic_class = heuristic["classification"]
    heuristic_score_map = {
        "confirmed_phishing": 95,
        "homograph": 85 if heuristic.get("brand_name") else 70,
        "combo_squatting": 72,
        "brand_impersonation": 70,
        "typosquatting": 62 if heuristic.get("risk_level") == "High" else 42,
        "suspicious_unverified": 10,
        "legitimate": 0,
    }
    heuristic_score = heuristic_score_map.get(heuristic_class, 15)

    evidence: list[dict[str, str]] = []
    if db_match:
        db_class = db_match["classification"]
        db_score_map = {
            "confirmed_phishing": 95 if db_match["verification_status"] == "verified" else 85,
            "homograph": 85,
            "combo_squatting": 75,
            "brand_impersonation": 75,
            "typosquatting": 65,
            "suspicious_unverified": 35,
            "legitimate": 0,
        }
        db_score = db_score_map.get(db_class, 30)
        evidence.append(
            {
                "origin": "database",
                "reason": (
                    f"Matched '{db_match['normalized_domain']}' ({match_scope.replace('_', ' ')}) "
                    f"in {db_match['source']} as '{db_class}' "
                    f"(verification: {db_match['verification_status']})."
                ),
            }
        )
        for item in db_match.get("evidence") or []:
            evidence.append({"origin": "database", "reason": str(item)})

        # If DB says legitimate (e.g. Tranco), only override if strong local homograph/brand attack found
        if db_class == "legitimate" and heuristic_class in {"homograph", "combo_squatting", "brand_impersonation"}:
            final_class = heuristic_class
            final_score = max(db_score, heuristic_score)
            prediction_type = "hybrid_database_and_heuristic"
            attack_technique = heuristic["attack_technique"]
        else:
            final_class = db_class
            final_score = max(db_score, heuristic_score) if db_class != "legitimate" else 0
            prediction_type = "database_match"
            attack_technique = db_match.get("attack_technique") or heuristic.get("attack_technique")

        if heuristic_class != "suspicious_unverified" and heuristic_class != db_class:
            for r in heuristic.get("reasons", []):
                evidence.append({"origin": "heuristic", "reason": r})

        impersonated_brand = db_match.get("brand_name") or heuristic.get("brand_name")
        legitimate_domain = db_match.get("legitimate_domain") or heuristic.get("legitimate_domain")
        dataset_source = db_match["source"]
        source_reference = db_match.get("source_reference")
        verification_status = db_match["verification_status"]
    else:
        final_class = heuristic_class
        final_score = heuristic_score
        prediction_type = "heuristic_prediction"
        attack_technique = heuristic.get("attack_technique")
        impersonated_brand = heuristic.get("brand_name")
        legitimate_domain = heuristic.get("legitimate_domain")
        dataset_source = "local_heuristic_engine"
        source_reference = None
        verification_status = "unverified_not_in_database"
        evidence.append(
            {
                "origin": "heuristic",
                "reason": "Domain was not found in local intelligence tables; classification is a heuristic prediction.",
            }
        )
        for r in heuristic.get("reasons", []):
            evidence.append({"origin": "heuristic", "reason": r})

    final_risk_level = risk_level_from_score(final_score)
    if db_match and db_match["classification"] == "confirmed_phishing":
        final_risk_level = db_match["risk_level"] if db_match["risk_level"] in {"High", "Critical"} else "Critical"

    return {
        "submitted_domain": norm["hostname"],
        "normalized_domain": norm["normalized_domain"],
        "registrable_domain": norm["registrable_domain"],
        "unicode_domain": norm["unicode_domain"],
        "classification": final_class,
        "prediction_source": prediction_type,
        "database_matched": db_match is not None,
        "database_match_scope": match_scope,
        "impersonated_brand": impersonated_brand,
        "original_legitimate_domain": legitimate_domain,
        "attack_technique": attack_technique,
        "dataset_source": dataset_source,
        "source_reference": source_reference,
        "verification_status": verification_status,
        "risk_score": final_score,
        "risk_level": final_risk_level,
        "evidence": evidence,
        "idn_analysis": heuristic["idn"],
        "database_record": db_match,
    }


def get_domain_intel_stats(db: OrmSession) -> dict:
    """Return aggregate counts per classification, source breakdown, and import history."""
    class_rows = db.execute(
        select(DomainIntelligence.classification, func.count(DomainIntelligence.id)).group_by(
            DomainIntelligence.classification
        )
    ).all()
    counts_by_class = {cls: 0 for cls in VALID_CLASSIFICATIONS}
    for cls, count in class_rows:
        counts_by_class[cls] = int(count)

    source_rows = db.execute(
        select(DomainIntelligence.source, func.count(DomainIntelligence.id)).group_by(
            DomainIntelligence.source
        )
    ).all()
    counts_by_source = {src: int(cnt) for src, cnt in source_rows}

    last_success = db.scalar(
        select(func.max(DatasetImportRun.finished_at)).where(
            DatasetImportRun.status.in_(["success", "partial"])
        )
    )
    last_import_record = db.scalar(
        select(func.max(DomainIntelligence.imported_at))
    )
    last_update = last_success or last_import_record

    runs = db.scalars(
        select(DatasetImportRun).order_by(DatasetImportRun.started_at.desc()).limit(30)
    ).all()
    import_runs = [
        {
            "id": run.id,
            "source": run.source,
            "status": run.status,
            "dataset_file": run.dataset_file,
            "total_rows": run.total_rows,
            "imported_count": run.imported_count,
            "updated_count": run.updated_count,
            "skipped_count": run.skipped_count,
            "error_message": run.error_message,
            "started_at": run.started_at.isoformat() if run.started_at else None,
            "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        }
        for run in runs
    ]

    total_records = sum(counts_by_class.values())
    return {
        "total_records": total_records,
        "total_legitimate": counts_by_class["legitimate"],
        "total_confirmed_phishing": counts_by_class["confirmed_phishing"],
        "total_typosquatting": counts_by_class["typosquatting"],
        "total_homograph": counts_by_class["homograph"],
        "total_combo_squatting": counts_by_class["combo_squatting"],
        "total_brand_impersonation": counts_by_class["brand_impersonation"],
        "total_suspicious_unverified": counts_by_class["suspicious_unverified"],
        "counts_by_classification": counts_by_class,
        "counts_by_source": counts_by_source,
        "last_successful_update": last_update.isoformat() if last_update else None,
        "import_runs": import_runs,
        "import_summary": {
            "total_runs": len(import_runs),
            "successful_runs": sum(1 for r in import_runs if r["status"] == "success"),
            "failed_or_unavailable_runs": sum(
                1 for r in import_runs if r["status"] not in {"success", "partial"}
            ),
        },
    }


def _apply_filters(
    stmt,
    search: str | None = None,
    classification: str | None = None,
    source: str | None = None,
    risk_level: str | None = None,
):
    if search:
        term = f"%{search.strip().lower()}%"
        stmt = stmt.where(
            or_(
                DomainIntelligence.normalized_domain.like(term),
                DomainIntelligence.domain.like(term),
                DomainIntelligence.brand_name.ilike(term),
                DomainIntelligence.legitimate_domain.like(term),
            )
        )
    if classification:
        stmt = stmt.where(DomainIntelligence.classification == classification)
    if source:
        stmt = stmt.where(DomainIntelligence.source == source)
    if risk_level:
        stmt = stmt.where(DomainIntelligence.risk_level == risk_level)
    return stmt


def query_domain_intel_records(
    db: OrmSession,
    *,
    search: str | None = None,
    classification: str | None = None,
    source: str | None = None,
    risk_level: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> dict:
    page = max(1, page)
    page_size = max(1, min(200, page_size))

    count_stmt = _apply_filters(
        select(func.count(DomainIntelligence.id)),
        search=search,
        classification=classification,
        source=source,
        risk_level=risk_level,
    )
    total = int(db.scalar(count_stmt) or 0)

    rows_stmt = (
        _apply_filters(
            select(DomainIntelligence),
            search=search,
            classification=classification,
            source=source,
            risk_level=risk_level,
        )
        .order_by(DomainIntelligence.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    items = [_row_to_dict(row) for row in db.scalars(rows_stmt).all()]
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total + page_size - 1) // page_size),
    }


def iter_domain_intel_csv(
    db: OrmSession,
    *,
    search: str | None = None,
    classification: str | None = None,
    source: str | None = None,
    risk_level: str | None = None,
    max_rows: int = 50000,
) -> Iterator[str]:
    """Stream filtered domain intelligence records as RFC 4180 CSV."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "domain",
            "normalized_domain",
            "registrable_domain",
            "brand_name",
            "legitimate_domain",
            "classification",
            "attack_technique",
            "risk_level",
            "source",
            "source_reference",
            "original_label",
            "verification_status",
            "first_seen",
            "last_seen",
            "imported_at",
        ]
    )
    yield output.getvalue()
    output.seek(0)
    output.truncate(0)

    stmt = (
        _apply_filters(
            select(DomainIntelligence),
            search=search,
            classification=classification,
            source=source,
            risk_level=risk_level,
        )
        .order_by(DomainIntelligence.id.asc())
        .limit(max_rows)
    )
    for row in db.scalars(stmt.execution_options(yield_per=2000)):
        writer.writerow(
            [
                row.id,
                row.domain,
                row.normalized_domain,
                row.registrable_domain or "",
                row.brand_name or "",
                row.legitimate_domain or "",
                row.classification,
                row.attack_technique or "",
                row.risk_level,
                row.source,
                row.source_reference or "",
                row.original_label or "",
                row.verification_status,
                row.first_seen.isoformat() if row.first_seen else "",
                row.last_seen.isoformat() if row.last_seen else "",
                row.imported_at.isoformat() if row.imported_at else "",
            ]
        )
        yield output.getvalue()
        output.seek(0)
        output.truncate(0)

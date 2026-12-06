import json
import logging
import os
import re
import uuid
from datetime import datetime
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import select

from .auth import CurrentUser, require_role, router as auth_router
from .benchmark_dataset import (
    DatasetFormatError,
    DatasetUnavailableError,
    EmailDatasetFormatError,
    EmailDatasetUnavailableError,
    build_email_pair_for_message,
    load_email_dataset,
    load_message_records,
)
from .correlation import analyze_qr_payloads, build_evidence, correlate_scan
from .dataset_generator import generate_dataset
from .dataset_importer import ALL_SOURCES, run_dataset_import
from .domain_classifier import VALID_CLASSIFICATIONS
from .domain_intelligence import (
    get_domain_intel_stats,
    iter_domain_intel_csv,
    query_domain_intel_records,
)
from .fusion import collapse_url_signals, fuse, fuse_url
from .logo_analyzer import analyze_image
from .ml_pipeline import ARTIFACT_DIR, evaluate_model, invalidate_trained_artifacts, train_model as train_text_model
from .message_analyzer import analyze_eml, analyze_message
from .migrations import upgrade_database
from .predictor import (
    predict_message as run_message_prediction,
    predict_message_labels as run_message_batch_prediction,
)
from .reporting import pdf_report
from .storage import OfficialDomain, URL, Session, User, get_scan, list_scans, save_feedback, save_scan
from .url_analyzer import (
    DEFAULT_BRAND_RECORDS,
    analyze_url,
    analyze_url_details,
    compare_domain_similarity,
    normalize_domain,
    registered_domain,
    url_risk_policy,
)
from .url_ml import predict_url, train_url_model
from .url_benchmark_dataset import (
    UrlDatasetFormatError,
    UrlDatasetUnavailableError,
    load_url_dataset,
)
from .qr_benchmark_dataset import (
    QrDatasetFormatError,
    QrDatasetUnavailableError,
    load_qr_dataset,
    read_qr_image,
)
from .domain_benchmark_dataset import (
    DomainDatasetFormatError,
    DomainDatasetUnavailableError,
    load_domain_dataset,
)

if URL.startswith("sqlite"):
    upgrade_database(URL)

app = FastAPI(title="PhishGuard API", version="2.0.0")
app.include_router(auth_router)
logger = logging.getLogger(__name__)


@app.middleware("http")
async def add_security_headers(request, call_next):
    try:
        response = await call_next(request)
    except Exception:
        logger.exception("Unhandled API request error")
        response = JSONResponse(status_code=500, content={"detail": "Internal server error"})
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; "
        "form-action 'self'; object-src 'none'; img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        f"connect-src 'self' {os.getenv('CSP_CONNECT_ORIGINS', 'http://localhost:8000 http://127.0.0.1:8000 http://192.168.29.200:8000')}"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


cors_origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://192.168.29.200:5173",
]
cors_origins.extend(
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "").split(",")
    if origin.strip()
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class StrictRequest(BaseModel):
    model_config = ConfigDict(strict=True)


class UrlReq(StrictRequest):
    url: str = Field(min_length=3, max_length=2048)


class MsgReq(StrictRequest):
    text: str = Field(min_length=1, max_length=20000)


class UnifiedReq(StrictRequest):
    url: str | None = Field(None, max_length=2048)
    text: str | None = Field(None, max_length=20000)

    @model_validator(mode="after")
    def require_input(self):
        if not self.url and not self.text:
            raise ValueError("Provide url and/or text")
        return self


class Feedback(StrictRequest):
    scan_id: str = Field(min_length=1, max_length=32)
    note: str = Field("", max_length=1000)


class DatasetGenerateReq(StrictRequest):
    count: Literal[1000, 5000, 10000] = 1000
    seed: int = Field(42, ge=0, le=2**32 - 1)
    spam_ratio: float = Field(0.5, ge=0.05, le=0.95)


class MLTrainReq(StrictRequest):
    seed: int = Field(42, ge=0, le=2**32 - 1)


class MLPredictReq(StrictRequest):
    text: str = Field(min_length=1, max_length=20000)

    @field_validator("text")
    @classmethod
    def require_non_whitespace(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Message text must not be empty")
        return value


class BenchmarkEvaluateReq(StrictRequest):
    scope: Literal[
        "all_available_modalities",
        "domains_urls",
        "messages_emails",
        "logos_qr",
        "messages",
        "urls",
        "domains",
        "emails",
        "logos",
        "qr_codes",
    ]


class OfficialDomainReq(StrictRequest):
    brand: str = Field(min_length=2, max_length=100)
    official_domain: str = Field(min_length=3, max_length=253)
    alternate_domains: list[str] = Field(default_factory=list, max_length=20)
    approved_subdomains: list[str] = Field(default_factory=list, max_length=40)
    aliases: list[str] = Field(default_factory=list, max_length=30)
    category: Literal["banking", "payments", "e-commerce", "social-media", "government", "technology", "courier", "other"]
    source: str = Field(min_length=3, max_length=512)
    last_verified_at: str | None = Field(None, max_length=40)

    @field_validator("brand", "source")
    @classmethod
    def strip_required_text(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Value must not be blank")
        return normalized

    @field_validator("last_verified_at")
    @classmethod
    def validate_verification_timestamp(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("last_verified_at must be an ISO-8601 timestamp") from exc
        return value


class DomainIntelRefreshReq(StrictRequest):
    sources: list[Literal["tranco", "typosquatting", "phishtank", "openphish"]] = Field(
        default_factory=lambda: list(ALL_SOURCES),
        min_length=1,
        max_length=4,
    )
    download: bool = False
    tranco_limit: int | None = Field(None, ge=100, le=1000000)


def _effective_brand_records() -> list[dict]:
    records = {record["key"]: dict(record) for record in DEFAULT_BRAND_RECORDS}
    for record in records.values():
        for field in ("aliases", "alternate_domains", "approved_subdomains"):
            record[field] = list(record.get(field, []))
    with Session() as session:
        configured = session.scalars(select(OfficialDomain)).all()
    for row in configured:
        if not row.active:
            records.pop(row.brand_key, None)
            continue
        records[row.brand_key] = {
            "key": row.brand_key,
            "brand": row.brand,
            "official_domain": row.official_domain,
            "alternate_domains": list(row.alternate_domains),
            "approved_subdomains": list(row.approved_subdomains),
            "aliases": list(row.aliases),
            "category": row.category,
            "source": row.source,
            "last_verified_at": row.last_verified_at,
            "reference_status": "admin_attested" if row.last_verified_at else "admin_configured",
        }
    return sorted(records.values(), key=lambda record: record["brand"].casefold())


def _normalize_reference_domain(value: str, wildcard: bool = False) -> str:
    candidate = value.strip()
    prefix = "*." if wildcard and candidate.startswith("*.") else ""
    host = candidate[2:] if prefix else candidate
    _, ascii_host = normalize_domain(host)
    return prefix + ascii_host


def _validate_official_domain_payload(payload: OfficialDomainReq) -> dict:
    official = _normalize_reference_domain(payload.official_domain)
    alternates = [_normalize_reference_domain(domain) for domain in payload.alternate_domains]
    allowed_roots = [official, *alternates]
    approved = [
        _normalize_reference_domain(domain, wildcard=True)
        for domain in payload.approved_subdomains
    ]
    for subdomain in approved:
        suffix = subdomain[2:] if subdomain.startswith("*.") else subdomain
        if not any(suffix == root or suffix.endswith("." + root) for root in allowed_roots):
            raise ValueError(f"Approved subdomain {subdomain} must belong to the official or alternate domain")
    key = re.sub(r"[^a-z0-9-]+", "-", payload.brand.casefold()).strip("-")
    if not key:
        raise ValueError("Brand name must contain letters or digits")
    return {
        "brand_key": key[:64],
        "brand": payload.brand,
        "official_domain": official,
        "alternate_domains": sorted(set(alternates)),
        "approved_subdomains": sorted(set(approved)),
        "aliases": sorted(
            {alias.strip().casefold() for alias in payload.aliases if alias.strip()}
            or {re.sub(r"[^a-z0-9]", "", payload.brand.casefold())}
        ),
        "category": payload.category,
        "source": payload.source,
        "last_verified_at": payload.last_verified_at,
        "active": True,
    }


def _save(result: dict, user: CurrentUser) -> dict:
    result["id"] = uuid.uuid4().hex
    save_scan(result, user.id)
    return result


def _user(user: CurrentUser = Depends(require_role("user"))) -> CurrentUser:
    return user


def _admin(user: CurrentUser = Depends(require_role("admin"))) -> CurrentUser:
    return user


def _fuse_message(signals: list[dict], links: list[str], text: str) -> dict:
    if not text.strip():
        return {**fuse(signals), "links": links}
    prediction = run_message_prediction(text)
    if not prediction["available"]:
        return {**fuse(signals), "links": links}
    spam_probability = prediction["class_probabilities"].get("SPAM", 0.0)
    result = fuse(signals, spam_probability)
    result["links"] = links
    result["ml_attribution"] = prediction
    return result


def _analyze_url_inputs(urls: list[str], brand_records: list[dict] | None = None) -> list[dict]:
    records = _effective_brand_records() if brand_records is None else brand_records
    seen = set()
    analyses = []
    for submitted_url in urls:
        normalized_input = submitted_url.strip()
        if not normalized_input or normalized_input in seen:
            continue
        seen.add(normalized_input)
        analyses.append(analyze_url_details(normalized_input, records))
    return analyses


def _url_signals(url_analyses: list[dict]) -> list[dict]:
    signals = []
    for analysis in url_analyses:
        url_key = analysis.get("registered_domain") or analysis.get("input_url", "invalid-url")
        for signal in analysis.get("signals", []):
            signals.append(
                {
                    "label": f"{analysis.get('input_url', 'URL')}: {signal['label']}",
                    "points": signal["points"],
                    "group": f"url:{url_key}:{signal.get('group', signal['label'])}",
                }
            )
    return collapse_url_signals(signals)


def _ensure_url_risk_policies(url_analyses: list[dict]) -> None:
    for analysis in url_analyses:
        if "risk_policy" not in analysis:
            url_only = fuse_url(analysis.get("signals", []))
            analysis["risk_policy"] = url_risk_policy(
                url_only["risk_score"],
                analysis.get("brand_match"),
            )


def _attach_correlated_evidence(
    result: dict,
    text: str,
    url_analyses: list[dict],
    brand_records: list[dict],
    message_signals: list[dict] | None = None,
    email: dict | None = None,
    visual: dict | None = None,
) -> dict:
    result["url_analyses"] = url_analyses
    if url_analyses:
        result["url_analysis"] = url_analyses[0]
        if url_analyses[0].get("domain_intelligence"):
            result["domain_intelligence"] = url_analyses[0]["domain_intelligence"]
    result["cross_modal"] = correlate_scan(text, url_analyses, brand_records)
    result["evidence"] = build_evidence(
        message_signals=message_signals or [],
        url_analyses=url_analyses,
        email=email,
        visual=visual,
    )
    return result


def _validate_image_mime(content_type: str | None, image_format: str) -> None:
    allowed = {
        "image/png": "PNG",
        "image/jpeg": "JPEG",
        "image/webp": "WEBP",
    }
    if content_type in (None, "", "application/octet-stream"):
        return
    expected = allowed.get(content_type.casefold())
    if expected is None or expected != image_format:
        raise HTTPException(415, "Image MIME type does not match a supported image format")


def _apply_domain_intel_verdict(result: dict, analysis: dict, has_url_model_prob: bool = False) -> None:
    intel = analysis.get("domain_intelligence") or {}
    cls = intel.get("classification")
    db_matched = bool(intel.get("database_matched"))
    brand_status = (analysis.get("brand_match") or {}).get("status")
    if db_matched and cls == "confirmed_phishing":
        analysis["risk_policy"]["confirmed_malicious"] = True
        analysis["risk_policy"]["verdict"] = "HIGH RISK"
        analysis["risk_policy"]["band"] = "CRITICAL RISK" if result["risk_score"] >= 75 else "HIGH RISK"
    elif (
        db_matched
        and cls == "legitimate"
        and result["risk_score"] < 25
        and not has_url_model_prob
        and brand_status in {"no_configured_brand_match", "configured_reference_match"}
    ):
        result["verdict"] = "SAFE"
        analysis["risk_policy"]["verdict"] = "GENUINE / SAFE"
        analysis["risk_policy"]["database_baseline"] = "legitimate"


def _url_scan_result(url: str) -> dict:
    brand_records = _effective_brand_records()
    analysis = analyze_url_details(url, brand_records)
    model_result = predict_url(url) if analysis["valid"] else {
        "available": False,
        "predicted_label": None,
        "class_probabilities": {},
        "confidence": None,
        "model_version": None,
        "note": "URL could not be passed to the optional model.",
    }
    probability = model_result["class_probabilities"].get("PHISHING") if model_result["available"] else None
    result = fuse_url(analysis["signals"], probability)
    analysis["risk_policy"] = url_risk_policy(result["risk_score"], analysis["brand_match"])
    _apply_domain_intel_verdict(result, analysis, has_url_model_prob=probability is not None)
    result.update(
        {
            "submitted_url": url,
            "url_analysis": analysis,
            "url_verdict": analysis["risk_policy"]["verdict"],
            "url_model": model_result,
        }
    )
    return _attach_correlated_evidence(
        result,
        "",
        [analysis],
        brand_records,
    )


@app.get("/health")
def health():
    return {"ok": True}


def _binary_benchmark_metrics(actual: list[int], predicted: list[int]) -> dict:
    true_negatives = sum(
        actual_label == 0 and predicted_label == 0
        for actual_label, predicted_label in zip(actual, predicted)
    )
    false_positives = sum(
        actual_label == 0 and predicted_label == 1
        for actual_label, predicted_label in zip(actual, predicted)
    )
    false_negatives = sum(
        actual_label == 1 and predicted_label == 0
        for actual_label, predicted_label in zip(actual, predicted)
    )
    true_positives = sum(
        actual_label == 1 and predicted_label == 1
        for actual_label, predicted_label in zip(actual, predicted)
    )
    total = len(actual)
    correct = true_positives + true_negatives
    precision = true_positives / (true_positives + false_positives) if true_positives + false_positives else 0.0
    recall = true_positives / (true_positives + false_negatives) if true_positives + false_negatives else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "total_samples": total,
        "correct_predictions": correct,
        "incorrect_predictions": total - correct,
        "true_positives": true_positives,
        "true_negatives": true_negatives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "accuracy": correct / total if total else None,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "confusion_matrix": {
            "labels": ["Genuine", "Untrusted"],
            "values": [[true_negatives, false_positives], [false_negatives, true_positives]],
        },
    }


@app.get("/api/benchmark/modalities")
def benchmark_modalities(user: CurrentUser = Depends(_user)):
    try:
        load_message_records()
        messages_available = True
    except (DatasetUnavailableError, DatasetFormatError):
        messages_available = False
    try:
        load_url_dataset()
        urls_available = True
    except (UrlDatasetUnavailableError, UrlDatasetFormatError):
        urls_available = False
    try:
        load_qr_dataset()
        qr_codes_available = True
    except (QrDatasetUnavailableError, QrDatasetFormatError):
        qr_codes_available = False
    try:
        load_domain_dataset()
        domains_available = True
    except (DomainDatasetUnavailableError, DomainDatasetFormatError):
        domains_available = False
    try:
        load_email_dataset()
        emails_available = True
    except (EmailDatasetUnavailableError, EmailDatasetFormatError):
        emails_available = False
    return {
        "modalities": [
            {
                "modality": modality,
                "configured": (
                    messages_available if modality == "messages"
                    else domains_available if modality == "domains"
                    else urls_available if modality == "urls"
                    else emails_available if modality == "emails"
                    else qr_codes_available if modality == "qr_codes"
                    else False
                ),
            }
            for modality in (
                "messages",
                "domains",
                "urls",
                "emails",
                "logos",
                "qr_codes",
            )
        ]
    }


@app.get("/api/benchmark/counts")
def benchmark_counts(user: CurrentUser = Depends(_user)):
    try:
        records = load_message_records()
    except DatasetUnavailableError as exc:
        raise HTTPException(503, str(exc)) from exc
    except DatasetFormatError as exc:
        raise HTTPException(422, str(exc)) from exc

    genuine = sum(record["label"] == 0 for record in records)
    untrusted = sum(record["label"] == 1 for record in records)
    counts = {"messages": {"genuine": genuine, "untrusted": untrusted}}
    try:
        url_dataset = load_url_dataset()
    except (UrlDatasetUnavailableError, UrlDatasetFormatError):
        url_dataset = None
    if url_dataset is not None:
        counts["urls"] = {
            "genuine": url_dataset["counts"]["genuine"],
            "fake": url_dataset["counts"]["fake"],
            "sampled_genuine": len(url_dataset["samples"]["genuine"]),
            "sampled_fake": len(url_dataset["samples"]["fake"]),
            "invalid_rows": url_dataset["invalid_rows"],
            "unknown_label_rows": url_dataset["unknown_label_rows"],
        }
    try:
        qr_dataset = load_qr_dataset()
    except (QrDatasetUnavailableError, QrDatasetFormatError):
        qr_dataset = None
    if qr_dataset is not None:
        counts["qr_codes"] = {
            "genuine": qr_dataset["counts"]["genuine"],
            "malicious": qr_dataset["counts"]["malicious"],
            "sampled_genuine": qr_dataset["counts"]["genuine"],
            "sampled_malicious": qr_dataset["counts"]["malicious"],
        }
    try:
        domain_dataset = load_domain_dataset()
    except (DomainDatasetUnavailableError, DomainDatasetFormatError):
        domain_dataset = None
    if domain_dataset is not None:
        counts["domains"] = {
            "genuine": domain_dataset["counts"]["genuine"],
            "fake": domain_dataset["counts"]["fake"],
            "sampled_genuine": len(domain_dataset["samples"]["genuine"]),
            "sampled_fake": len(domain_dataset["samples"]["fake"]),
        }
    try:
        email_dataset = load_email_dataset()
    except (EmailDatasetUnavailableError, EmailDatasetFormatError):
        email_dataset = None
    if email_dataset is not None:
        counts["emails"] = {
            "genuine": email_dataset["counts"]["genuine"],
            "fake": email_dataset["counts"]["fake"],
            "sampled_genuine": len(email_dataset["samples"]["genuine"]),
            "sampled_fake": len(email_dataset["samples"]["fake"]),
        }
    return {"modalities": counts}


@app.get("/api/benchmark/sample")
def benchmark_sample(
    modality: str = Query(min_length=1, max_length=32),
    label: Literal["genuine", "untrusted"] = Query(),
    exclude_ids: str | None = Query(None, max_length=50000),
    user: CurrentUser = Depends(_user),
):
    if modality != "messages":
        raise HTTPException(409, f"{modality.title()} dataset is not configured yet.")
    try:
        records = load_message_records()
    except DatasetUnavailableError as exc:
        raise HTTPException(503, str(exc)) from exc
    except DatasetFormatError as exc:
        raise HTTPException(422, str(exc)) from exc

    excluded = set()
    if exclude_ids:
        excluded = {item for item in exclude_ids.split(",") if item}
        if any(not re.fullmatch(r"msg-\d{5,}", item) for item in excluded):
            raise HTTPException(422, "exclude_ids contains an invalid sample ID.")

    selected_label = 0 if label == "genuine" else 1
    sample = next(
        (
            record
            for record in records
            if record["label"] == selected_label and record["id"] not in excluded
        ),
        None,
    )
    if sample is None:
        message = (
            "All matching samples have been used."
            if excluded
            else f"No {label} message samples are available."
        )
        raise HTTPException(404, message)
    return {
        **sample,
        "email_attachment": build_email_pair_for_message(sample, records),
    }


@app.get("/api/benchmark/email/sample")
def next_email_sample(
    label: Literal["genuine", "fake"] = Query(),
    exclude_ids: str | None = Query(None, max_length=50000),
    user: CurrentUser = Depends(_user),
):
    try:
        dataset = load_email_dataset()
    except EmailDatasetUnavailableError as exc:
        raise HTTPException(503, str(exc)) from exc
    except EmailDatasetFormatError as exc:
        raise HTTPException(422, str(exc)) from exc

    excluded = set()
    if exclude_ids:
        excluded = {item for item in exclude_ids.split(",") if item}
        if any(not re.fullmatch(r"eml-(?:genuine|fake)-\d{5}", item) for item in excluded):
            raise HTTPException(422, "exclude_ids contains an invalid email sample ID.")

    sample = next(
        (record for record in dataset["samples"][label] if record["id"] not in excluded),
        None,
    )
    if sample is None:
        message = (
            "All matching email samples have been used."
            if excluded
            else f"No {label} email samples are available."
        )
        raise HTTPException(404, message)
    return sample


@app.get("/api/samples/next")
def next_url_sample(
    modality: Literal["url", "urls"] = Query(),
    label: Literal["genuine", "fake"] = Query(),
    exclude_ids: str | None = Query(None, max_length=50000),
    user: CurrentUser = Depends(_user),
):
    try:
        dataset = load_url_dataset()
    except UrlDatasetUnavailableError as exc:
        raise HTTPException(503, str(exc)) from exc
    except UrlDatasetFormatError as exc:
        raise HTTPException(422, str(exc)) from exc

    excluded = set()
    if exclude_ids:
        excluded = {item for item in exclude_ids.split(",") if item}
        if any(not re.fullmatch(r"url-(?:genuine|fake)-\d{4}", item) for item in excluded):
            raise HTTPException(422, "exclude_ids contains an invalid URL sample ID.")

    sample = next(
        (record for record in dataset["samples"][label] if record["id"] not in excluded),
        None,
    )
    if sample is None:
        message = (
            "All matching URL samples have been used."
            if excluded
            else f"No {label} URL samples are available."
        )
        raise HTTPException(404, message)
    return sample


@app.get("/api/benchmark/domain/sample")
def next_domain_sample(
    label: Literal["genuine", "fake"] = Query(),
    exclude_ids: str | None = Query(None, max_length=50000),
    user: CurrentUser = Depends(_user),
):
    try:
        dataset = load_domain_dataset()
    except DomainDatasetUnavailableError as exc:
        raise HTTPException(503, str(exc)) from exc
    except DomainDatasetFormatError as exc:
        raise HTTPException(422, str(exc)) from exc

    excluded = set()
    if exclude_ids:
        excluded = {item for item in exclude_ids.split(",") if item}
        if any(not re.fullmatch(r"dom-(?:genuine|fake)-\d{4}", item) for item in excluded):
            raise HTTPException(422, "exclude_ids contains an invalid domain sample ID.")

    sample = next(
        (record for record in dataset["samples"][label] if record["id"] not in excluded),
        None,
    )
    if sample is None:
        message = (
            "All matching domain samples have been used."
            if excluded
            else f"No {label} domain samples are available."
        )
        raise HTTPException(404, message)
    return sample


@app.get("/api/benchmark/qr/sample")
def next_qr_sample(
    label: Literal["genuine", "malicious"] = Query(),
    exclude_ids: str | None = Query(None, max_length=50000),
    user: CurrentUser = Depends(_user),
):
    try:
        dataset = load_qr_dataset()
    except QrDatasetUnavailableError as exc:
        raise HTTPException(503, str(exc)) from exc
    except QrDatasetFormatError as exc:
        raise HTTPException(422, str(exc)) from exc

    excluded = set()
    if exclude_ids:
        excluded = {item for item in exclude_ids.split(",") if item}
        if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", item) for item in excluded):
            raise HTTPException(422, "exclude_ids contains an invalid QR sample ID.")

    sample = next(
        (record for record in dataset["samples"][label] if record["id"] not in excluded),
        None,
    )
    if sample is None:
        message = (
            "All matching QR samples have been used."
            if excluded
            else f"No {label} QR samples are available."
        )
        raise HTTPException(404, message)

    return {
        **{key: value for key, value in sample.items() if key != "image_path"},
        "source_dataset": dataset["source_dataset"],
        "image_url": f"/api/benchmark/qr/sample/{sample['id']}/image",
    }


@app.get("/api/benchmark/qr/sample/{sample_id}/image")
def download_qr_sample_image(
    sample_id: str,
    user: CurrentUser = Depends(_user),
):
    try:
        sample, image = read_qr_image(sample_id)
    except KeyError as exc:
        raise HTTPException(404, "QR sample was not found.") from exc
    except QrDatasetUnavailableError as exc:
        raise HTTPException(503, str(exc)) from exc
    except QrDatasetFormatError as exc:
        raise HTTPException(422, str(exc)) from exc

    return Response(
        content=image,
        media_type="image/png",
        headers={
            "Content-Disposition": f'attachment; filename="{sample["download_filename"]}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.post("/api/benchmark/evaluate")
def benchmark_evaluate(
    payload: BenchmarkEvaluateReq,
    user: CurrentUser = Depends(_user),
):
    if payload.scope in {"qr_codes", "logos_qr"}:
        try:
            load_qr_dataset()
        except QrDatasetUnavailableError as exc:
            raise HTTPException(503, str(exc)) from exc
        except QrDatasetFormatError as exc:
            raise HTTPException(422, str(exc)) from exc
        raise HTTPException(
            409,
            "Logos & QR Code samples can be screened individually, but a trained PhishGuard image/QR classifier is required for benchmark metrics.",
        )
    if payload.scope not in {"all_available_modalities", "domains_urls", "messages_emails", "messages", "urls", "domains", "emails"}:
        raise HTTPException(409, f"{payload.scope.replace('_', ' ').title()} dataset is not configured.")
    actual_by_modality: dict[str, list[int]] = {}
    predicted_by_modality: dict[str, list[int]] = {}
    not_configured = ["logos"]
    not_evaluated: list[str] = []

    if payload.scope in {"all_available_modalities", "messages_emails", "messages"}:
        try:
            message_records = load_message_records()
        except DatasetUnavailableError as exc:
            raise HTTPException(503, str(exc)) from exc
        except DatasetFormatError as exc:
            raise HTTPException(422, str(exc)) from exc

        message_predictions = run_message_batch_prediction(
            [record["text"] for record in message_records]
        )
        if message_predictions is None:
            raise HTTPException(
                409,
                "A trained PhishGuard message classifier is required to run the benchmark.",
            )
        if len(message_predictions) != len(message_records) or any(
            label not in {"HAM", "SPAM"} for label in message_predictions
        ):
            raise HTTPException(502, "The message classifier returned unsupported predictions.")
        actual_by_modality["messages"] = [record["label"] for record in message_records]
        predicted_by_modality["messages"] = [
            0 if label == "HAM" else 1 for label in message_predictions
        ]

    if payload.scope in {"all_available_modalities", "domains_urls", "urls"}:
        try:
            url_dataset = load_url_dataset()
        except UrlDatasetUnavailableError as exc:
            if payload.scope == "urls":
                raise HTTPException(503, str(exc)) from exc
            not_configured.append("urls")
            url_dataset = None
        except UrlDatasetFormatError as exc:
            if payload.scope == "urls":
                raise HTTPException(422, str(exc)) from exc
            not_configured.append("urls")
            url_dataset = None

        if url_dataset is not None:
            url_samples = [
                *url_dataset["samples"]["genuine"],
                *url_dataset["samples"]["fake"],
            ]
            url_predictions: list[int] = []
            for record in url_samples:
                prediction = predict_url(record["url"])
                if not prediction["available"]:
                    if payload.scope == "urls":
                        raise HTTPException(
                            409,
                            "A trained PhishGuard URL classifier is required to evaluate URL samples.",
                        )
                    not_evaluated.append("urls")
                    url_predictions = []
                    break
                label = prediction["predicted_label"]
                if label in {"PHISHING", "MALICIOUS"}:
                    url_predictions.append(1)
                elif label in {"LEGITIMATE", "BENIGN"}:
                    url_predictions.append(0)
                else:
                    raise HTTPException(502, "The URL classifier returned an unsupported prediction.")
            if url_predictions:
                actual_by_modality["urls"] = [
                    0 if record["ground_truth"] == "genuine" else 1
                    for record in url_samples
                ]
                predicted_by_modality["urls"] = url_predictions

    if payload.scope in {"all_available_modalities", "domains_urls", "domains"}:
        try:
            domain_dataset = load_domain_dataset()
        except DomainDatasetUnavailableError as exc:
            if payload.scope in {"domains", "domains_urls"}:
                raise HTTPException(503, str(exc)) from exc
            not_configured.append("domains")
            domain_dataset = None
        except DomainDatasetFormatError as exc:
            if payload.scope in {"domains", "domains_urls"}:
                raise HTTPException(422, str(exc)) from exc
            not_configured.append("domains")
            domain_dataset = None

        if domain_dataset is not None:
            domain_samples = [
                *domain_dataset["samples"]["genuine"],
                *domain_dataset["samples"]["fake"],
            ]
            brand_records = _effective_brand_records()
            domain_predictions: list[int] = []
            for record in domain_samples:
                analysis = analyze_url_details(record["url"], brand_records)
                fused = fuse_url(analysis.get("signals", []))
                intel_cls = (analysis.get("domain_intelligence") or {}).get("classification")
                is_fake = (
                    fused["verdict"] in {"PHISHING", "SUSPICIOUS"}
                    or intel_cls in {
                        "confirmed_phishing",
                        "typosquatting",
                        "homograph",
                        "combo_squatting",
                        "brand_impersonation",
                    }
                )
                domain_predictions.append(1 if is_fake else 0)
            actual_by_modality["domains"] = [
                0 if record["ground_truth"] == "genuine" else 1
                for record in domain_samples
            ]
            predicted_by_modality["domains"] = domain_predictions

    if payload.scope in {"all_available_modalities", "messages_emails", "emails"}:
        try:
            email_dataset = load_email_dataset()
        except EmailDatasetUnavailableError as exc:
            if payload.scope == "emails":
                raise HTTPException(503, str(exc)) from exc
            not_configured.append("emails")
            email_dataset = None
        except EmailDatasetFormatError as exc:
            if payload.scope == "emails":
                raise HTTPException(422, str(exc)) from exc
            not_configured.append("emails")
            email_dataset = None

        if email_dataset is not None:
            email_samples = [
                *email_dataset["samples"]["genuine"],
                *email_dataset["samples"]["fake"],
            ]
            email_predictions: list[int] = []
            for record in email_samples:
                parsed_eml = analyze_eml(record["eml_content"].encode("utf-8"), include_text=True)
                fused_eml = fuse(parsed_eml["signals"])
                email_predictions.append(1 if fused_eml["verdict"] in {"PHISHING", "SUSPICIOUS"} else 0)
            actual_by_modality["emails"] = [
                0 if record["ground_truth"] == "genuine" else 1
                for record in email_samples
            ]
            predicted_by_modality["emails"] = email_predictions

    if payload.scope == "all_available_modalities":
        try:
            load_qr_dataset()
        except (QrDatasetUnavailableError, QrDatasetFormatError):
            not_configured.append("qr_codes")
        else:
            not_evaluated.append("qr_codes")

    per_modality = {}
    actual: list[int] = []
    predicted: list[int] = []
    for modality, modality_actual in actual_by_modality.items():
        modality_predicted = predicted_by_modality[modality]
        per_modality[modality] = {
            "evaluated": len(modality_actual),
            "accuracy": _binary_benchmark_metrics(modality_actual, modality_predicted)["accuracy"],
            "configured": True,
        }
        actual.extend(modality_actual)
        predicted.extend(modality_predicted)

    return {
        **_binary_benchmark_metrics(actual, predicted),
        "per_modality": per_modality,
        "not_configured_modalities": not_configured,
        "not_evaluated_modalities": not_evaluated,
    }


@app.post("/api/v1/scan/url")
def scan_url(payload: UrlReq, user: CurrentUser = Depends(_user)):
    return _save(_url_scan_result(payload.url), user)


@app.post("/api/v1/scan/message")
def scan_message(payload: MsgReq, user: CurrentUser = Depends(_user)):
    message_signals, links = analyze_message(payload.text)
    brand_records = _effective_brand_records()
    url_analyses = _analyze_url_inputs(links, brand_records)
    _ensure_url_risk_policies(url_analyses)
    signals = message_signals + _url_signals(url_analyses)
    result = _fuse_message(signals, links, payload.text)
    _attach_correlated_evidence(
        result,
        payload.text,
        url_analyses,
        brand_records,
        message_signals=message_signals,
    )
    return _save(result, user)


@app.post("/api/v1/scan/unified")
def scan_unified(payload: UnifiedReq, user: CurrentUser = Depends(_user)):
    message_signals = []
    links = []
    url_analyses = []
    brand_records = _effective_brand_records()
    url_probability = None
    if payload.url:
        url_result = _url_scan_result(payload.url)
        url_analysis = url_result["url_analysis"]
        url_analyses.append(url_analysis)
        if url_result["url_model"]["available"]:
            url_probability = url_result["url_model"]["class_probabilities"].get("PHISHING")
    if payload.text:
        message_signals, links = analyze_message(payload.text)
        url_analyses.extend(
            _analyze_url_inputs(links, brand_records)
        )
    unique_analyses = {}
    for analysis in url_analyses:
        unique_analyses.setdefault(analysis["input_url"], analysis)
    url_analyses = list(unique_analyses.values())
    _ensure_url_risk_policies(url_analyses)
    url_analysis = url_analyses[0] if url_analyses else None
    signals = message_signals + _url_signals(url_analyses)
    if payload.text:
        prediction = run_message_prediction(payload.text)
        message_probability = prediction["class_probabilities"].get("SPAM") if prediction["available"] else None
        available_probabilities = [value for value in (url_probability, message_probability) if value is not None]
        result = fuse(signals, max(available_probabilities) if available_probabilities else None)
        result["links"] = links
        if prediction["available"]:
            result["ml_attribution"] = prediction
        if url_analyses:
            result["url_verdict"] = url_analysis["risk_policy"]["verdict"]
        _attach_correlated_evidence(
            result,
            payload.text,
            url_analyses,
            brand_records,
            message_signals=message_signals,
        )
        return _save(result, user)
    if url_analyses:
        result = fuse_url(_url_signals(url_analyses), url_probability)
        url_analysis = next(
            (analysis for analysis in url_analyses if analysis["input_url"] == payload.url),
            url_analyses[0],
        )
        _apply_domain_intel_verdict(result, url_analysis, has_url_model_prob=url_probability is not None)
        result.update(
            {
                "submitted_url": payload.url,
                "url_verdict": url_analysis["risk_policy"]["verdict"],
                "url_model": url_result["url_model"] if payload.url else None,
                "links": links,
            }
        )
        _attach_correlated_evidence(
            result,
            "",
            url_analyses,
            brand_records,
        )
        return _save(result, user)
    result = {**fuse(signals), "links": links}
    _attach_correlated_evidence(result, payload.text or "", [], brand_records, message_signals)
    return _save(result, user)


def _apply_email_genuine_verdict(result: dict, email: dict | None, prediction: dict | None = None) -> None:
    if not email:
        return
    headers = email.get("headers") or {}
    auth_pass = (
        headers.get("spf") == "pass"
        and headers.get("dkim") == "pass"
        and headers.get("dmarc") == "pass"
        and not headers.get("reply_to_mismatch")
    )
    ml_ok = not prediction or not prediction.get("available") or prediction.get("predicted_label") == "HAM"
    if auth_pass and result.get("risk_score", 100) == 0 and ml_ok:
        result["verdict"] = "SAFE"


@app.post("/api/v1/scan/multimodal")
async def scan_multimodal(
    url: str | None = Form(None, max_length=2048),
    text: str | None = Form(None, max_length=20000),
    file: UploadFile | None = File(None),
    email_file: UploadFile | None = File(None),
    user: CurrentUser = Depends(_user),
):
    if not url and not text and not file and not email_file:
        raise HTTPException(422, "Provide text, a URL, or an EML/image file")

    email = None
    visual = None
    file_text = ""
    file_signals = []
    file_links = []
    for upload in (file, email_file):
        if not upload:
            continue
        filename = (upload.filename or "").casefold()
        if filename.endswith(".eml") or upload.content_type == "message/rfc822":
            raw = await upload.read(2_000_001)
            if len(raw) > 2_000_000:
                raise HTTPException(413, "EML exceeds 2 MB")
            try:
                email = analyze_eml(raw, include_text=True)
            except Exception as exc:
                logger.exception("Could not parse uploaded EML")
                raise HTTPException(400, "Could not parse EML") from exc
            file_text = " ".join(
                (file_text, email.pop("message_text", ""), email["headers"].get("subject", ""))
            ).strip()
            file_signals = [*file_signals, *email["signals"]]
            file_links = [*file_links, *email["links"]]
        else:
            data = await upload.read(5_000_001)
            if len(data) > 5_000_000:
                raise HTTPException(413, "Image exceeds 5 MB")
            try:
                visual = analyze_image(data)
            except Exception as exc:
                logger.exception("Could not decode uploaded image")
                raise HTTPException(415, "Invalid or unsupported image") from exc
            _validate_image_mime(upload.content_type, visual["format"])
            visual["qr_analysis"] = analyze_qr_payloads(visual["qr_payloads"])
            file_links = [
                *file_links,
                *(
                    item["url"]
                    for item in visual["qr_analysis"]
                    if item["type"] == "url"
                ),
            ]

    combined_text = "\n".join(part for part in (text or "", file_text) if part).strip()
    message_signals, message_links = analyze_message(text) if text else ([], [])
    links = list(dict.fromkeys([*message_links, *file_links]))
    brand_records = _effective_brand_records()
    url_inputs = ([url] if url else []) + links
    url_analyses = _analyze_url_inputs(url_inputs, brand_records)
    _ensure_url_risk_policies(url_analyses)
    signals = message_signals + file_signals + _url_signals(url_analyses)

    url_model = None
    url_probability = None
    if url:
        direct_analysis = next(
            (analysis for analysis in url_analyses if analysis["input_url"] == url.strip()),
            None,
        )
        if direct_analysis and direct_analysis["valid"]:
            url_model = predict_url(url)
            if url_model["available"]:
                url_probability = url_model["class_probabilities"].get("PHISHING")
        else:
            url_model = {
                "available": False,
                "predicted_label": None,
                "class_probabilities": {},
                "confidence": None,
                "model_version": None,
                "note": "URL could not be passed to the optional model.",
            }

    prediction = run_message_prediction(combined_text) if combined_text else None
    message_probability = (
        prediction["class_probabilities"].get("SPAM")
        if prediction and prediction["available"]
        else None
    )
    probabilities = [value for value in (url_probability, message_probability) if value is not None]
    result = fuse(signals, max(probabilities) if probabilities else None)
    result.update(
        {
            "submitted_url": url,
            "links": links,
            "url_model": url_model,
        }
    )
    if prediction and prediction["available"]:
        result["ml_attribution"] = prediction
    if email:
        result["email"] = email
        _apply_email_genuine_verdict(result, email, prediction)
    if visual:
        result["visual"] = visual
    if url_analyses:
        result["url_verdict"] = url_analyses[0]["risk_policy"]["verdict"]
    _attach_correlated_evidence(
        result,
        combined_text,
        url_analyses,
        brand_records,
        message_signals=message_signals,
        email=email,
        visual=visual,
    )
    return _save(result, user)


def _domain_analysis(domain: str) -> dict:
    if len(domain) > 253:
        raise HTTPException(422, "Domain exceeds the 253-character limit")
    try:
        unicode_domain, _ = normalize_domain(domain)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return analyze_url_details(
        f"https://{unicode_domain}/",
        _effective_brand_records(),
    )


@app.get("/api/v1/url-analysis/{scan_id}")
def get_url_analysis(scan_id: str, user: CurrentUser = Depends(_user)):
    scan = get_scan(scan_id, user.id)
    if not scan or "url_analysis" not in scan:
        raise HTTPException(404, "URL analysis not found")
    return scan["url_analysis"]


@app.get("/api/v1/domain/intelligence/{domain}")
def domain_intelligence(domain: str, user: CurrentUser = Depends(_user)):
    analysis = _domain_analysis(domain)
    return {
        "domain": analysis["original_domain"],
        "registered_domain": analysis["registered_domain"],
        "brand_match": analysis["brand_match"],
        "similar_domains": analysis["similar_domains"],
        "url_structure": analysis["structure"],
        "idn": analysis["idn"],
        "domain_intelligence": analysis.get("domain_intelligence"),
        "live_intelligence": analysis["active_checks"],
        "note": "Local URL structure, configured brand references, and domain intelligence database were checked; external live APIs were not queried.",
    }


@app.get("/api/v1/domain/similarity/{domain}")
def domain_similarity(domain: str, user: CurrentUser = Depends(_user)):
    analysis = _domain_analysis(domain)
    return {
        "domain": analysis["original_domain"],
        "registered_domain": analysis["registered_domain"],
        "matches": analysis["similar_domains"],
    }


@app.get("/api/v1/domain/brand-match/{domain}")
def domain_brand_match(domain: str, user: CurrentUser = Depends(_user)):
    analysis = _domain_analysis(domain)
    return {
        "domain": analysis["original_domain"],
        "registered_domain": analysis["registered_domain"],
        "brand_match": analysis["brand_match"],
    }


@app.get("/api/v1/threat-intel/{domain}")
def domain_threat_intelligence(domain: str, user: CurrentUser = Depends(_user)):
    analysis = _domain_analysis(domain)
    return {
        "domain": analysis["original_domain"],
        "status": "not_configured",
        "providers": analysis["active_checks"]["threat_intelligence"]["providers"],
        "local_intelligence": analysis.get("domain_intelligence"),
        "checked_at": None,
        "note": "No live external threat-intelligence provider API was queried; local domain intelligence database results are attached separately. Not checked does not mean clean.",
    }


@app.get("/api/v1/domain-intel/stats")
def domain_intel_stats(user: CurrentUser = Depends(_user)):
    with Session() as session:
        return get_domain_intel_stats(session)


@app.get("/api/v1/domain-intel/records")
def domain_intel_records(
    search: str | None = Query(None, max_length=253),
    classification: str | None = Query(None, max_length=32),
    source: str | None = Query(None, max_length=64),
    risk_level: Literal["Low", "Medium", "High", "Critical"] | None = Query(None),
    page: int = Query(1, ge=1, le=100000),
    page_size: int = Query(25, ge=1, le=200),
    user: CurrentUser = Depends(_user),
):
    if classification and classification not in VALID_CLASSIFICATIONS:
        raise HTTPException(422, f"Invalid classification filter: {classification}")
    with Session() as session:
        return query_domain_intel_records(
            session,
            search=search,
            classification=classification,
            source=source,
            risk_level=risk_level,
            page=page,
            page_size=page_size,
        )


@app.get("/api/v1/domain-intel/export.csv")
def domain_intel_export_csv(
    search: str | None = Query(None, max_length=253),
    classification: str | None = Query(None, max_length=32),
    source: str | None = Query(None, max_length=64),
    risk_level: Literal["Low", "Medium", "High", "Critical"] | None = Query(None),
    user: CurrentUser = Depends(_user),
):
    if classification and classification not in VALID_CLASSIFICATIONS:
        raise HTTPException(422, f"Invalid classification filter: {classification}")

    def _stream():
        with Session() as session:
            yield from iter_domain_intel_csv(
                session,
                search=search,
                classification=classification,
                source=source,
                risk_level=risk_level,
            )

    return StreamingResponse(
        _stream(),
        media_type="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=phishguard-domain-intelligence.csv",
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/v1/admin/domain-intel/refresh")
def admin_refresh_domain_intel(
    payload: DomainIntelRefreshReq,
    user: CurrentUser = Depends(_admin),
):
    brands = _effective_brand_records()
    with Session() as session:
        result = run_dataset_import(
            sources=payload.sources,
            download=payload.download,
            tranco_max_rows=payload.tranco_limit,
            brand_records=brands,
            db=session,
        )
        stats = get_domain_intel_stats(session)
    return {**result, "stats": stats}


@app.get("/api/v1/admin/domain-intel/imports")
def admin_domain_intel_imports(user: CurrentUser = Depends(_admin)):
    with Session() as session:
        stats = get_domain_intel_stats(session)
    return {
        "last_successful_update": stats["last_successful_update"],
        "import_summary": stats["import_summary"],
        "import_runs": stats["import_runs"],
    }


@app.get("/api/v1/admin/official-domains")
def list_official_domains(user: CurrentUser = Depends(_admin)):
    return _effective_brand_records()


@app.put("/api/v1/admin/official-domains/{brand_key}")
def save_official_domain(
    brand_key: str,
    payload: OfficialDomainReq,
    user: CurrentUser = Depends(_admin),
):
    normalized_key = re.sub(r"[^a-z0-9-]+", "-", brand_key.casefold()).strip("-")
    if not normalized_key or normalized_key != brand_key.casefold() or len(normalized_key) > 64:
        raise HTTPException(422, "brand_key must use lowercase letters, digits, or hyphens")
    try:
        values = _validate_official_domain_payload(payload)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if values["brand_key"] != normalized_key:
        raise HTTPException(422, "brand_key must match the normalized brand name")
    with Session() as session:
        record = session.get(OfficialDomain, normalized_key)
        if record is None:
            record = OfficialDomain(**values)
            session.add(record)
        else:
            for field, value in values.items():
                setattr(record, field, value)
        session.commit()
    return next(
        record for record in _effective_brand_records()
        if record["key"] == normalized_key
    )


@app.delete("/api/v1/admin/official-domains/{brand_key}")
def disable_official_domain(brand_key: str, user: CurrentUser = Depends(_admin)):
    normalized_key = brand_key.casefold()
    if not re.fullmatch(r"[a-z0-9-]{1,64}", normalized_key):
        raise HTTPException(422, "Invalid brand key")
    effective = next(
        (record for record in _effective_brand_records() if record["key"] == normalized_key),
        None,
    )
    if effective is None:
        raise HTTPException(404, "Official-domain record not found")
    with Session() as session:
        record = session.get(OfficialDomain, normalized_key)
        if record is None:
            record = OfficialDomain(
                brand_key=normalized_key,
                brand=effective["brand"],
                official_domain=effective["official_domain"],
                alternate_domains=effective.get("alternate_domains", []),
                approved_subdomains=effective.get("approved_subdomains", []),
                aliases=effective.get("aliases", []),
                category=effective.get("category", "other"),
                source=effective.get("source", "Bundled seed reference; operator verification required"),
                last_verified_at=effective.get("last_verified_at"),
                active=False,
            )
            session.add(record)
        else:
            record.active = False
        session.commit()
    return {"ok": True, "brand_key": normalized_key, "active": False}


@app.post("/api/v1/scan/eml")
async def scan_eml(file: UploadFile = File(...), user: CurrentUser = Depends(_user)):
    if file.content_type not in ("message/rfc822", "application/octet-stream", "text/plain"):
        raise HTTPException(415, "Upload an .eml file")
    raw = await file.read(2_000_001)
    if len(raw) > 2_000_000:
        raise HTTPException(413, "EML exceeds 2 MB")
    try:
        details = analyze_eml(raw, include_text=True)
    except Exception as exc:
        raise HTTPException(400, "Could not parse EML") from exc
    message_text = " ".join(
        (details.pop("message_text", ""), details["headers"].get("subject", ""))
    ).strip()
    brand_records = _effective_brand_records()
    url_analyses = _analyze_url_inputs(details["links"], brand_records)
    signals = details["signals"] + _url_signals(url_analyses)
    result = (
        _fuse_message(signals, details["links"], message_text)
        if message_text
        else {**fuse(signals), "links": details["links"]}
    )
    result["email"] = details
    _apply_email_genuine_verdict(result, details, result.get("ml_attribution"))
    _attach_correlated_evidence(
        result,
        message_text,
        url_analyses,
        brand_records,
        email=details,
    )
    return _save(result, user)


@app.post("/api/v1/scan/logo")
async def scan_logo(file: UploadFile = File(...), user: CurrentUser = Depends(_user)):
    data = await file.read(5_000_001)
    if len(data) > 5_000_000:
        raise HTTPException(413, "Image exceeds 5 MB")
    try:
        result = analyze_image(data)
    except Exception as exc:
        logger.exception("Could not decode uploaded image")
        raise HTTPException(415, "Invalid or unsupported image") from exc
    _validate_image_mime(file.content_type, result["format"])
    result["qr_analysis"] = analyze_qr_payloads(result["qr_payloads"])
    url_analyses = _analyze_url_inputs(
        [item["url"] for item in result["qr_analysis"] if item["type"] == "url"]
    )
    _ensure_url_risk_policies(url_analyses)
    signals = _url_signals(url_analyses)
    scan_result = {**fuse(signals), "visual": result}
    _attach_correlated_evidence(
        scan_result,
        "",
        url_analyses,
        _effective_brand_records(),
        visual=result,
    )
    return _save(scan_result, user)


@app.get("/api/v1/scans/{scan_id}")
def get_scan_route(scan_id: str, user: CurrentUser = Depends(_user)):
    scan = get_scan(scan_id, user.id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan


@app.get("/api/v1/scans")
def scans(user: CurrentUser = Depends(_user)):
    return list_scans(user.id)


@app.post("/api/v1/feedback")
def feedback(payload: Feedback, user: CurrentUser = Depends(_user)):
    if not get_scan(payload.scan_id, user.id):
        raise HTTPException(404, "Scan not found")
    save_feedback(payload.scan_id, payload.note.replace("\x00", ""), user.id)
    return {"ok": True}


@app.get("/api/v1/stats")
def stats(user: CurrentUser = Depends(_user)):
    verdicts = [scan["verdict"] for scan in list_scans(user.id)]
    phishing = verdicts.count("PHISHING")
    suspicious = verdicts.count("SUSPICIOUS")
    return {
        "total": len(verdicts),
        "phishing": phishing,
        "suspicious": suspicious,
        "unverified": len(verdicts) - phishing - suspicious,
        "false_positive_rate": None,
        "note": "No scan is verified safe; legacy SAFE results are included as unverified. FPR requires adjudicated labelled feedback.",
    }


@app.get("/api/v1/scans/{scan_id}/report.pdf")
def report(scan_id: str, user: CurrentUser = Depends(_user)):
    scan = get_scan(scan_id, user.id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return Response(
        pdf_report(scan),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=phishguard-{scan_id}.pdf"},
    )


@app.get("/api/v1/model/metrics")
def metrics(user: CurrentUser = Depends(_user)):
    for metrics_path in (ARTIFACT_DIR / "metrics.json", Path("metrics.json")):
        try:
            with metrics_path.open("r", encoding="utf-8") as metrics_file:
                return json.load(metrics_file)
        except FileNotFoundError:
            continue
    return {"available": False, "note": "Run python train_model.py train; default training data is synthetic"}


@app.post("/api/v1/ml/generate-dataset")
def ml_generate_dataset(payload: DatasetGenerateReq, user: CurrentUser = Depends(_admin)):
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    dataset_path = ARTIFACT_DIR / "messages.csv"
    try:
        metadata = generate_dataset(dataset_path, payload.count, payload.seed, payload.spam_ratio)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    invalidate_trained_artifacts(ARTIFACT_DIR)
    return {"ok": True, **metadata}


@app.post("/api/v1/ml/train")
def ml_train(payload: MLTrainReq, user: CurrentUser = Depends(_admin)):
    dataset_path = ARTIFACT_DIR / "messages.csv"
    if not dataset_path.is_file():
        raise HTTPException(409, "Generate a dataset before training")
    try:
        return train_text_model(dataset_path, ARTIFACT_DIR, payload.seed)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/v1/ml/evaluate")
def ml_evaluate(user: CurrentUser = Depends(_admin)):
    dataset_path = ARTIFACT_DIR / "messages.csv"
    if not dataset_path.is_file():
        raise HTTPException(409, "Generate a dataset before evaluation")
    try:
        return evaluate_model(dataset_path, ARTIFACT_DIR)
    except FileNotFoundError as exc:
        raise HTTPException(409, "Train the classifier before evaluation") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/v1/ml/predict")
def ml_predict(payload: MLPredictReq, user: CurrentUser = Depends(_user)):
    try:
        return run_message_prediction(payload.text)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/api/v1/ml/metrics")
def ml_metrics(user: CurrentUser = Depends(_admin)):
    metrics_path = ARTIFACT_DIR / "metrics.json"
    if not metrics_path.is_file():
        dataset_metadata_path = ARTIFACT_DIR / "messages.metadata.json"
        dataset = {}
        if dataset_metadata_path.is_file():
            with dataset_metadata_path.open("r", encoding="utf-8") as metadata_file:
                dataset = json.load(metadata_file)
        return {
            "available": False,
            "dataset": dataset or None,
            "note": "Generate a dataset and train the classifier to produce metrics.",
        }
    with metrics_path.open("r", encoding="utf-8") as metrics_file:
        return {"available": True, **json.load(metrics_file)}


@app.get("/api/v1/ml/confusion-matrix")
def ml_confusion_matrix(user: CurrentUser = Depends(_admin)):
    image_path = ARTIFACT_DIR / "confusion_matrix.png"
    if not image_path.is_file():
        raise HTTPException(404, "No evaluated confusion matrix is available")
    return FileResponse(image_path, media_type="image/png", filename="phishguard-confusion-matrix.png")


@app.get("/api/v1/admin")
def admin_dashboard(user: CurrentUser = Depends(require_role("admin"))):
    with Session() as session:
        account_count = len(session.scalars(select(User.id)).all())
    return {"accounts": account_count}

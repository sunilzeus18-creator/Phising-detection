"""Automated downloader and idempotent importer for real-world domain intelligence datasets.

Supported sources:
1. cybers3clab/typosquatting_dataset (1_Raw_Domain_Dataset_labeled.csv, processed_dataframe.csv,
   typosquatting_enriched_db_sample_domain_only.csv)
2. Tranco top-1m legitimate domain baseline (https://tranco-list.eu/)
3. PhishTank verified phishing CSV feed (https://data.phishtank.com/data/online-valid.csv[.gz])
4. OpenPhish free community feed (https://openphish.com/feed.txt)

This module ONLY fetches the published dataset files; it never visits or connects to
submitted or malicious destination websites.
"""

from __future__ import annotations

import csv
import gzip
import html
import io
import json
import logging
import os
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import httpx
from sqlalchemy import insert, select, update
from sqlalchemy.orm import Session as OrmSession

from .domain_classifier import (
    analyze_idn_homograph,
    classify_domain_heuristically,
    detect_combo_squatting,
    extract_registrable_domain,
    is_ip_host,
    normalize_domain_full,
)
from .storage import DatasetImportRun, DomainIntelligence, Session as DefaultSession

logger = logging.getLogger(__name__)

ALL_SOURCES = ("tranco", "typosquatting", "phishtank", "openphish")

DEFAULT_RAW_DATA_DIR = Path(
    os.getenv(
        "PHISHGUARD_DOMAIN_DATA_DIR",
        Path(__file__).resolve().parent.parent / "data" / "raw_datasets",
    )
)

CYBERS3CLAB_URLS = {
    "1_Raw_Domain_Dataset_labeled.csv": [
        "https://raw.githubusercontent.com/cybers3clab/typosquatting_dataset/main/1_Raw_Domain_Dataset_labeled.csv",
        "https://raw.githubusercontent.com/cybers3clab/typosquatting_dataset/bf3bc38/1_Raw_Domain_Dataset_labeled.csv",
    ],
    "processed_dataframe.csv": [
        "https://raw.githubusercontent.com/cybers3clab/typosquatting_dataset/main/processed_dataframe.csv",
    ],
    "typosquatting_enriched_db_sample_domain_only.csv": [
        "https://raw.githubusercontent.com/cybers3clab/typosquatting_dataset/main/typosquatting_enriched_db_sample_domain_only.csv",
    ],
}

TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_META_URL = "https://tranco-list.eu/api/lists/date/latest"
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"

_ASCII_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


class FeedUnavailableError(Exception):
    def __init__(self, message: str, status: str = "unavailable"):
        super().__init__(message)
        self.status = status


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None


def _fast_normalize(raw_domain: str) -> dict[str, object] | None:
    """Fast-path normalization for clean ASCII domains, falling back to full IDNA/Unicode."""
    candidate = (raw_domain or "").strip().strip(".").lower()
    if not candidate or len(candidate) > 253:
        return None
    if (
        candidate.isascii()
        and "xn--" not in candidate
        and _ASCII_DOMAIN_RE.match(candidate)
    ):
        psl = extract_registrable_domain(candidate)
        return {
            "hostname": candidate,
            "unicode_domain": candidate,
            "normalized_domain": candidate,
            "registrable_domain": psl["registrable_domain"],
            "is_ip": False,
        }
    try:
        norm = normalize_domain_full(raw_domain)
        return {
            "hostname": str(norm["hostname"]),
            "unicode_domain": str(norm["unicode_domain"]),
            "normalized_domain": str(norm["normalized_domain"]),
            "registrable_domain": str(norm["registrable_domain"]),
            "is_ip": bool(norm["is_ip"]),
        }
    except ValueError:
        return None


def _brand_lookup_maps(brand_records: list[dict]) -> tuple[dict[str, dict], dict[str, dict]]:
    by_name: dict[str, dict] = {}
    by_alias: dict[str, dict] = {}
    for rec in brand_records:
        by_name[rec["brand"].casefold()] = rec
        for alias in rec.get("aliases", []):
            by_alias[str(alias).casefold()] = rec
        by_alias[rec["official_domain"].split(".")[0].casefold()] = rec
    return by_name, by_alias


def _resolve_brand(target_name: str | None, by_name: dict[str, dict], by_alias: dict[str, dict]) -> tuple[str | None, str | None]:
    if not target_name:
        return None, None
    cleaned = html.unescape(target_name).strip()
    if not cleaned or cleaned.casefold() in {"other", "unknown", "none"}:
        return None, None
    key = cleaned.casefold()
    rec = by_name.get(key) or by_alias.get(re.sub(r"[^a-z0-9]", "", key))
    if rec:
        return rec["brand"], rec["official_domain"]
    return cleaned[:128], None


def _download_file(client: httpx.Client, url: str, dest: Path, headers: dict[str, str] | None = None) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    resp = client.get(url, headers=headers or {})
    if resp.status_code == 429:
        limit = resp.headers.get("x-request-limit")
        interval = resp.headers.get("x-request-limit-interval")
        raise FeedUnavailableError(
            f"Rate limited (HTTP 429) by {url}" + (f" [limit={limit}/{interval}]" if limit else ""),
            status="rate_limited",
        )
    if resp.status_code >= 400:
        raise FeedUnavailableError(f"HTTP {resp.status_code} from {url}", status="unavailable")
    dest.write_bytes(resp.content)
    return dest


def download_typosquatting_files(data_dir: Path, client: httpx.Client | None = None) -> dict[str, Path]:
    target_dir = data_dir / "typosquatting"
    target_dir.mkdir(parents=True, exist_ok=True)
    results: dict[str, Path] = {}
    own_client = client is None
    http = client or httpx.Client(follow_redirects=True, timeout=60.0, headers={"User-Agent": "PhishGuard-Intel/2.0"})
    try:
        for filename, urls in CYBERS3CLAB_URLS.items():
            dest = target_dir / filename
            last_err: Exception | None = None
            for url in urls:
                try:
                    _download_file(http, url, dest)
                    results[filename] = dest
                    last_err = None
                    break
                except Exception as exc:
                    last_err = exc
            if last_err is not None and not dest.is_file():
                raise FeedUnavailableError(f"Failed downloading {filename}: {last_err}") from last_err
            if dest.is_file():
                results[filename] = dest
    finally:
        if own_client:
            http.close()
    return results


def download_tranco_file(data_dir: Path, client: httpx.Client | None = None) -> tuple[Path, str]:
    target_dir = data_dir / "tranco"
    target_dir.mkdir(parents=True, exist_ok=True)
    dest = target_dir / "top-1m.csv.zip"
    meta_file = target_dir / "latest.json"
    list_id = "latest"
    own_client = client is None
    http = client or httpx.Client(follow_redirects=True, timeout=90.0, headers={"User-Agent": "PhishGuard-Intel/2.0"})
    try:
        try:
            meta_resp = http.get(TRANCO_META_URL)
            if meta_resp.status_code == 200:
                meta = meta_resp.json()
                list_id = str(meta.get("list_id") or "latest")
                meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        except Exception:
            pass
        _download_file(http, TRANCO_ZIP_URL, dest)
    except Exception as exc:
        if not dest.is_file():
            raise FeedUnavailableError(f"Failed downloading Tranco list: {exc}") from exc
    finally:
        if own_client:
            http.close()
    return dest, list_id


def download_phishtank_file(data_dir: Path, client: httpx.Client | None = None) -> Path:
    target_dir = data_dir / "phishtank"
    target_dir.mkdir(parents=True, exist_ok=True)
    csv_dest = target_dir / "online-valid.csv"
    gz_dest = target_dir / "online-valid.csv.gz"
    api_key = os.getenv("PHISHTANK_API_KEY", "").strip()
    urls = (
        [
            f"https://data.phishtank.com/data/{api_key}/online-valid.csv.gz",
            f"https://data.phishtank.com/data/{api_key}/online-valid.csv",
        ]
        if api_key
        else [
            "https://data.phishtank.com/data/online-valid.csv.gz",
            "https://data.phishtank.com/data/online-valid.csv",
        ]
    )
    headers = {"User-Agent": os.getenv("PHISHTANK_USER_AGENT", "phishtank/phishguard-research")}
    own_client = client is None
    http = client or httpx.Client(follow_redirects=True, timeout=60.0)
    try:
        last_exc: Exception | None = None
        for url in urls:
            try:
                if url.endswith(".gz"):
                    _download_file(http, url, gz_dest, headers=headers)
                    csv_dest.write_bytes(gzip.decompress(gz_dest.read_bytes()))
                else:
                    _download_file(http, url, csv_dest, headers=headers)
                return csv_dest
            except FeedUnavailableError as exc:
                last_exc = exc
            except Exception as exc:
                last_exc = FeedUnavailableError(f"PhishTank download error: {exc}")
        if isinstance(last_exc, FeedUnavailableError):
            raise last_exc
        raise FeedUnavailableError("PhishTank feed unavailable")
    finally:
        if own_client:
            http.close()


def download_openphish_file(data_dir: Path, client: httpx.Client | None = None) -> Path:
    target_dir = data_dir / "openphish"
    target_dir.mkdir(parents=True, exist_ok=True)
    dest = target_dir / "feed.txt"
    own_client = client is None
    http = client or httpx.Client(follow_redirects=True, timeout=30.0, headers={"User-Agent": "PhishGuard-Intel/2.0"})
    try:
        _download_file(http, OPENPHISH_FEED_URL, dest)
        return dest
    except Exception as exc:
        if isinstance(exc, FeedUnavailableError):
            raise
        raise FeedUnavailableError(f"OpenPhish download error: {exc}") from exc
    finally:
        if own_client:
            http.close()


def _load_existing_index(db: OrmSession) -> dict[str, tuple[int, str, str, str]]:
    """Return {normalized_domain: (id, classification, source, verification_status)}."""
    rows = db.execute(
        select(
            DomainIntelligence.id,
            DomainIntelligence.normalized_domain,
            DomainIntelligence.classification,
            DomainIntelligence.source,
            DomainIntelligence.verification_status,
        )
    ).all()
    return {norm: (row_id, cls, src, ver) for row_id, norm, cls, src, ver in rows}


def _flush_batches(
    db: OrmSession,
    inserts: list[dict],
    updates: list[dict],
    insert_chunk: int = 5000,
    update_chunk: int = 1000,
) -> None:
    for i in range(0, len(inserts), insert_chunk):
        db.execute(insert(DomainIntelligence), inserts[i : i + insert_chunk])
    for i in range(0, len(updates), update_chunk):
        db.execute(update(DomainIntelligence), updates[i : i + update_chunk])
    db.commit()
    inserts.clear()
    updates.clear()


def _record_import_run(
    db: OrmSession,
    *,
    source: str,
    status: str,
    dataset_file: str | None,
    total_rows: int = 0,
    imported_count: int = 0,
    updated_count: int = 0,
    skipped_count: int = 0,
    error_message: str | None = None,
    started_at: datetime | None = None,
) -> dict:
    finished_at = _now_utc()
    run = DatasetImportRun(
        source=source,
        status=status,
        dataset_file=dataset_file,
        total_rows=total_rows,
        imported_count=imported_count,
        updated_count=updated_count,
        skipped_count=skipped_count,
        error_message=error_message,
        started_at=started_at or finished_at,
        finished_at=finished_at,
    )
    db.add(run)
    db.commit()
    return {
        "id": run.id,
        "source": source,
        "status": status,
        "dataset_file": dataset_file,
        "total_rows": total_rows,
        "imported_count": imported_count,
        "updated_count": updated_count,
        "skipped_count": skipped_count,
        "error_message": error_message,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
    }


def import_tranco(
    db: OrmSession,
    *,
    data_dir: Path = DEFAULT_RAW_DATA_DIR,
    download: bool = False,
    max_rows: int | None = None,
    existing_index: dict[str, tuple[int, str, str, str]] | None = None,
) -> dict:
    started_at = _now_utc()
    list_id = "latest"
    env_path = os.getenv("TRANCO_CSV_PATH", "").strip()
    source_path: Path | None = Path(env_path) if env_path else None

    if download:
        try:
            source_path, list_id = download_tranco_file(data_dir)
        except FeedUnavailableError as exc:
            return _record_import_run(
                db, source="tranco", status=exc.status, dataset_file=None,
                error_message=str(exc), started_at=started_at,
            )

    if source_path is None:
        zip_candidate = data_dir / "tranco" / "top-1m.csv.zip"
        csv_candidate = data_dir / "tranco" / "top-1m.csv"
        source_path = zip_candidate if zip_candidate.is_file() else csv_candidate if csv_candidate.is_file() else None
        meta_file = data_dir / "tranco" / "latest.json"
        if meta_file.is_file():
            try:
                list_id = str(json.loads(meta_file.read_text(encoding="utf-8")).get("list_id") or "latest")
            except Exception:
                pass

    if source_path is None or not source_path.is_file():
        return _record_import_run(
            db, source="tranco", status="unavailable", dataset_file=None,
            error_message="Tranco dataset file not found locally and download was not performed.",
            started_at=started_at,
        )

    if existing_index is None:
        existing_index = _load_existing_index(db)

    limit = max_rows
    if limit is None:
        env_limit = os.getenv("PHISHGUARD_TRANCO_LIMIT", "").strip()
        if env_limit.isdigit() and int(env_limit) > 0:
            limit = int(env_limit)

    now = _now_utc()
    total_rows = 0
    imported_count = 0
    updated_count = 0
    skipped_count = 0
    seen_in_batch: set[str] = set()
    inserts: list[dict] = []
    updates: list[dict] = []

    def _process_lines(lines_iter):
        nonlocal total_rows, imported_count, updated_count, skipped_count
        for raw_line in lines_iter:
            line = raw_line.strip()
            if not line or "," not in line:
                continue
            if limit is not None and total_rows >= limit:
                break
            total_rows += 1
            rank_str, raw_domain = line.split(",", 1)
            rank_str = rank_str.strip()
            raw_domain = raw_domain.strip()
            if not rank_str.isdigit():
                skipped_count += 1
                continue
            norm = _fast_normalize(raw_domain)
            if norm is None or norm["is_ip"]:
                skipped_count += 1
                continue
            ndom = str(norm["normalized_domain"])
            if ndom in seen_in_batch:
                skipped_count += 1
                continue
            seen_in_batch.add(ndom)

            existing = existing_index.get(ndom)
            if existing is not None:
                # Already present — idempotent re-import skips rewriting unchanged baseline rows
                skipped_count += 1
                continue

            inserts.append(
                {
                    "domain": raw_domain[:253],
                    "normalized_domain": ndom[:253],
                    "registrable_domain": str(norm["registrable_domain"])[:253],
                    "unicode_domain": str(norm["unicode_domain"])[:253],
                    "brand_name": None,
                    "legitimate_domain": str(norm["registrable_domain"])[:253],
                    "classification": "legitimate",
                    "attack_technique": "legitimate_baseline",
                    "risk_level": "Low",
                    "source": "tranco",
                    "source_reference": f"https://tranco-list.eu/ (list={list_id}, rank={rank_str})",
                    "original_label": f"tranco_rank_{rank_str}",
                    "verification_status": "verified_baseline",
                    "evidence": json.dumps([f"Tranco top-1M legitimate domain baseline (rank #{rank_str})."]),
                    "first_seen": now,
                    "last_seen": now,
                    "imported_at": now,
                }
            )
            existing_index[ndom] = (-1, "legitimate", "tranco", "verified_baseline")
            imported_count += 1
            if len(inserts) >= 5000:
                _flush_batches(db, inserts, updates)

    try:
        if source_path.suffix.lower() == ".zip":
            with zipfile.ZipFile(source_path, "r") as zf:
                csv_names = [n for n in zf.namelist() if n.endswith(".csv")]
                if not csv_names:
                    raise ValueError("Tranco ZIP archive contains no CSV file")
                with zf.open(csv_names[0], "r") as member:
                    _process_lines(io.TextIOWrapper(member, encoding="utf-8", errors="replace"))
        else:
            with source_path.open("r", encoding="utf-8", errors="replace") as f:
                _process_lines(f)
        if inserts or updates:
            _flush_batches(db, inserts, updates)
    except Exception as exc:
        db.rollback()
        return _record_import_run(
            db, source="tranco", status="failed", dataset_file=str(source_path),
            total_rows=total_rows, imported_count=imported_count, updated_count=updated_count,
            skipped_count=skipped_count, error_message=str(exc), started_at=started_at,
        )

    return _record_import_run(
        db, source="tranco", status="success", dataset_file=str(source_path),
        total_rows=total_rows, imported_count=imported_count, updated_count=updated_count,
        skipped_count=skipped_count, started_at=started_at,
    )


def import_typosquatting(
    db: OrmSession,
    brand_records: list[dict],
    *,
    data_dir: Path = DEFAULT_RAW_DATA_DIR,
    download: bool = False,
    existing_index: dict[str, tuple[int, str, str, str]] | None = None,
) -> dict:
    started_at = _now_utc()
    typo_dir = data_dir / "typosquatting"
    if download:
        try:
            download_typosquatting_files(data_dir)
        except FeedUnavailableError as exc:
            return _record_import_run(
                db, source="cybers3clab_typosquatting", status=exc.status, dataset_file=None,
                error_message=str(exc), started_at=started_at,
            )

    expected_files = [
        "1_Raw_Domain_Dataset_labeled.csv",
        "processed_dataframe.csv",
        "typosquatting_enriched_db_sample_domain_only.csv",
    ]
    present_files = [typo_dir / name for name in expected_files if (typo_dir / name).is_file()]
    if not present_files:
        return _record_import_run(
            db, source="cybers3clab_typosquatting", status="unavailable", dataset_file=None,
            error_message="Typosquatting CSV files not found locally and download was not performed.",
            started_at=started_at,
        )

    if existing_index is None:
        existing_index = _load_existing_index(db)

    now = _now_utc()
    total_rows = 0
    imported_count = 0
    updated_count = 0
    skipped_count = 0
    inserts: list[dict] = []
    updates: list[dict] = []

    def _upsert_domain(
        *,
        raw_domain: str,
        classification: str,
        attack_technique: str,
        risk_level: str,
        source_ref: str,
        original_label: str,
        verification_status: str,
        evidence_list: list[str],
        brand_name: str | None = None,
        legitimate_domain: str | None = None,
    ) -> None:
        nonlocal imported_count, updated_count, skipped_count
        norm = _fast_normalize(raw_domain)
        if norm is None or norm["is_ip"]:
            skipped_count += 1
            return
        ndom = str(norm["normalized_domain"])
        existing = existing_index.get(ndom)
        if existing is not None:
            row_id, existing_cls, existing_src, existing_ver = existing
            # Never downgrade confirmed_phishing or Tranco legitimate baseline
            if existing_cls == "confirmed_phishing" or (existing_src == "tranco" and existing_cls == "legitimate"):
                skipped_count += 1
                return
            # Upgrade dga/suspicious_unverified -> typosquatting when processed_dataframe.csv confirms Typo
            should_upgrade = (
                (existing_cls == "suspicious_unverified" and classification in {"typosquatting", "homograph", "combo_squatting", "brand_impersonation"})
                or (existing_cls == "typosquatting" and classification in {"homograph", "combo_squatting", "brand_impersonation"})
            )
            if should_upgrade and row_id > 0:
                updates.append(
                    {
                        "id": row_id,
                        "classification": classification,
                        "attack_technique": attack_technique,
                        "risk_level": risk_level,
                        "brand_name": brand_name,
                        "legitimate_domain": legitimate_domain,
                        "source_reference": source_ref[:512],
                        "original_label": original_label[:64],
                        "verification_status": verification_status[:64],
                        "evidence": json.dumps(evidence_list),
                        "last_seen": now,
                    }
                )
                existing_index[ndom] = (row_id, classification, existing_src, verification_status)
                updated_count += 1
            else:
                skipped_count += 1
            return

        inserts.append(
            {
                "domain": raw_domain[:253],
                "normalized_domain": ndom[:253],
                "registrable_domain": str(norm["registrable_domain"])[:253],
                "unicode_domain": str(norm["unicode_domain"])[:253],
                "brand_name": brand_name[:128] if brand_name else None,
                "legitimate_domain": legitimate_domain[:253] if legitimate_domain else (str(norm["registrable_domain"])[:253] if classification == "legitimate" else None),
                "classification": classification,
                "attack_technique": attack_technique,
                "risk_level": risk_level,
                "source": "cybers3clab_typosquatting",
                "source_reference": source_ref[:512],
                "original_label": original_label[:64],
                "verification_status": verification_status[:64],
                "evidence": json.dumps(evidence_list),
                "first_seen": now,
                "last_seen": now,
                "imported_at": now,
            }
        )
        existing_index[ndom] = (-1, classification, "cybers3clab_typosquatting", verification_status)
        imported_count += 1

    try:
        # 1. 1_Raw_Domain_Dataset_labeled.csv (columns: Domain, class in {legit, dga})
        raw_csv = typo_dir / "1_Raw_Domain_Dataset_labeled.csv"
        if raw_csv.is_file():
            with raw_csv.open("r", newline="", encoding="utf-8-sig", errors="replace") as f:
                reader = csv.DictReader(f)
                cols = {c.strip() for c in (reader.fieldnames or [])}
                if not {"Domain", "class"} <= cols:
                    raise ValueError(f"{raw_csv.name} schema mismatch: found columns {sorted(cols)}")
                for row in reader:
                    total_rows += 1
                    dom = (row.get("Domain") or "").strip()
                    raw_cls = (row.get("class") or "").strip()
                    if not dom:
                        skipped_count += 1
                        continue
                    if raw_cls.lower() == "legit":
                        _upsert_domain(
                            raw_domain=dom,
                            classification="legitimate",
                            attack_technique="legitimate_dataset_label",
                            risk_level="Low",
                            source_ref=f"{raw_csv.name}:class={raw_cls}",
                            original_label=raw_cls,
                            verification_status="dataset_labeled",
                            evidence_list=["Labeled 'legit' in cybers3clab 1_Raw_Domain_Dataset_labeled.csv."],
                        )
                    else:
                        _upsert_domain(
                            raw_domain=dom,
                            classification="suspicious_unverified",
                            attack_technique="dga_candidate",
                            risk_level="Medium",
                            source_ref=f"{raw_csv.name}:class={raw_cls}",
                            original_label=raw_cls,
                            verification_status="dataset_labeled",
                            evidence_list=[f"Labeled '{raw_cls}' in cybers3clab 1_Raw_Domain_Dataset_labeled.csv."],
                        )
                    if len(inserts) >= 5000 or len(updates) >= 1000:
                        _flush_batches(db, inserts, updates)
            if inserts or updates:
                _flush_batches(db, inserts, updates)
            existing_index = _load_existing_index(db)

        # 2. processed_dataframe.csv (columns: Domain, class in {NotTypo, Typo})
        proc_csv = typo_dir / "processed_dataframe.csv"
        if proc_csv.is_file():
            with proc_csv.open("r", newline="", encoding="utf-8-sig", errors="replace") as f:
                reader = csv.DictReader(f)
                cols = {c.strip() for c in (reader.fieldnames or [])}
                if not {"Domain", "class"} <= cols:
                    raise ValueError(f"{proc_csv.name} schema mismatch: found columns {sorted(cols)}")
                for row in reader:
                    total_rows += 1
                    dom = (row.get("Domain") or "").strip()
                    raw_cls = (row.get("class") or "").strip()
                    if not dom:
                        skipped_count += 1
                        continue
                    if raw_cls.lower() == "nottypo":
                        _upsert_domain(
                            raw_domain=dom,
                            classification="legitimate",
                            attack_technique="legitimate_dataset_label",
                            risk_level="Low",
                            source_ref=f"{proc_csv.name}:class={raw_cls}",
                            original_label=raw_cls,
                            verification_status="dataset_labeled",
                            evidence_list=["Labeled 'NotTypo' in cybers3clab processed_dataframe.csv."],
                        )
                    else:
                        _upsert_domain(
                            raw_domain=dom,
                            classification="typosquatting",
                            attack_technique="typosquatting_dataset",
                            risk_level="Medium",
                            source_ref=f"{proc_csv.name}:class={raw_cls}",
                            original_label=raw_cls,
                            verification_status="dataset_labeled",
                            evidence_list=["Labeled 'Typo' in cybers3clab processed_dataframe.csv."],
                        )
                    if len(inserts) >= 5000 or len(updates) >= 1000:
                        _flush_batches(db, inserts, updates)
            if inserts or updates:
                _flush_batches(db, inserts, updates)
            existing_index = _load_existing_index(db)

        # 3. typosquatting_enriched_db_sample_domain_only.csv (column: domain)
        enr_csv = typo_dir / "typosquatting_enriched_db_sample_domain_only.csv"
        if enr_csv.is_file():
            with enr_csv.open("r", newline="", encoding="utf-8-sig", errors="replace") as f:
                reader = csv.DictReader(f)
                cols = {c.strip() for c in (reader.fieldnames or [])}
                if "domain" not in cols:
                    raise ValueError(f"{enr_csv.name} schema mismatch: found columns {sorted(cols)}")
                for row in reader:
                    total_rows += 1
                    dom = (row.get("domain") or "").strip()
                    if not dom:
                        skipped_count += 1
                        continue
                    heur = classify_domain_heuristically(dom, brand_records)
                    cls = heur["classification"] if heur["classification"] != "legitimate" else "suspicious_unverified"
                    _upsert_domain(
                        raw_domain=dom,
                        classification=cls,
                        attack_technique=str(heur["attack_technique"]),
                        risk_level=str(heur["risk_level"]) if cls != "suspicious_unverified" else "Low",
                        source_ref=enr_csv.name,
                        original_label="enriched_sample_domain_only",
                        verification_status="unverified_candidate",
                        evidence_list=[
                            "Imported from cybers3clab typosquatting_enriched_db_sample_domain_only.csv.",
                            *heur.get("reasons", []),
                        ],
                        brand_name=heur.get("brand_name"),
                        legitimate_domain=heur.get("legitimate_domain"),
                    )

        if inserts or updates:
            _flush_batches(db, inserts, updates)
    except Exception as exc:
        db.rollback()
        return _record_import_run(
            db, source="cybers3clab_typosquatting", status="failed",
            dataset_file=", ".join(p.name for p in present_files),
            total_rows=total_rows, imported_count=imported_count, updated_count=updated_count,
            skipped_count=skipped_count, error_message=str(exc), started_at=started_at,
        )

    return _record_import_run(
        db, source="cybers3clab_typosquatting", status="success",
        dataset_file=", ".join(p.name for p in present_files),
        total_rows=total_rows, imported_count=imported_count, updated_count=updated_count,
        skipped_count=skipped_count, started_at=started_at,
    )


def _import_phishing_feed_rows(
    db: OrmSession,
    *,
    source: str,
    rows_iter,
    brand_records: list[dict],
    existing_index: dict[str, tuple[int, str, str, str]],
) -> tuple[int, int, int, int]:
    """Shared host-extraction & classification importer for PhishTank and OpenPhish feeds."""
    by_name, by_alias = _brand_lookup_maps(brand_records)
    now = _now_utc()
    total_rows = 0
    imported_count = 0
    updated_count = 0
    skipped_count = 0
    seen_hosts: set[str] = set()
    inserts: list[dict] = []
    updates: list[dict] = []

    for item in rows_iter:
        total_rows += 1
        raw_url = (item.get("url") or "").strip()
        if not raw_url:
            skipped_count += 1
            continue
        norm = _fast_normalize(raw_url)
        if norm is None:
            skipped_count += 1
            continue
        ndom = str(norm["normalized_domain"])
        if ndom in seen_hosts:
            skipped_count += 1
            continue
        seen_hosts.add(ndom)

        existing = existing_index.get(ndom)
        # Preserve Tranco / official legitimate platform roots (e.g. forms.gle, padlet.com, workers.dev)
        if existing is not None and existing[2] == "tranco" and existing[1] == "legitimate":
            skipped_count += 1
            continue

        verified = bool(item.get("verified"))
        first_seen = item.get("first_seen") or now
        last_seen = item.get("last_seen") or now
        source_ref = item.get("source_reference") or raw_url[:512]
        orig_label = item.get("original_label") or source
        ver_status = item.get("verification_status") or ("verified" if verified else "community_feed")
        risk_level = "Critical" if verified else "High"

        brand_name, leg_domain = _resolve_brand(item.get("target"), by_name, by_alias)
        idn_info = analyze_idn_homograph(ndom, str(norm["unicode_domain"]), ndom)
        combo = detect_combo_squatting(ndom, str(norm["registrable_domain"]), brand_records, str(idn_info["confusable_skeleton"]))
        if not brand_name and combo:
            brand_name = combo["brand"]
            leg_domain = combo["official_domain"]

        technique = "verified_phishing_url" if verified else "community_phishing_feed"
        evidence_list = list(item.get("evidence") or [])
        if idn_info["is_homograph_suspicious"]:
            technique = "idn_homograph_phishing"
            evidence_list.extend(idn_info["reasons"][:3])
        elif combo:
            technique = "combo_squatting_phishing"
            evidence_list.extend(combo["reasons"])

        if existing is not None:
            row_id, existing_cls, existing_src, _ = existing
            if existing_cls == "confirmed_phishing":
                # Keep verified PhishTank over OpenPhish; skip identical re-imports
                skipped_count += 1
                continue
            if row_id > 0:
                updates.append(
                    {
                        "id": row_id,
                        "classification": "confirmed_phishing",
                        "attack_technique": technique,
                        "risk_level": risk_level,
                        "brand_name": brand_name,
                        "legitimate_domain": leg_domain,
                        "source": source,
                        "source_reference": source_ref[:512],
                        "original_label": orig_label[:64],
                        "verification_status": ver_status[:64],
                        "evidence": json.dumps(evidence_list),
                        "last_seen": last_seen,
                    }
                )
                existing_index[ndom] = (row_id, "confirmed_phishing", source, ver_status)
                updated_count += 1
            else:
                skipped_count += 1
            continue

        inserts.append(
            {
                "domain": str(norm["hostname"])[:253],
                "normalized_domain": ndom[:253],
                "registrable_domain": str(norm["registrable_domain"])[:253],
                "unicode_domain": str(norm["unicode_domain"])[:253],
                "brand_name": brand_name[:128] if brand_name else None,
                "legitimate_domain": leg_domain[:253] if leg_domain else None,
                "classification": "confirmed_phishing",
                "attack_technique": technique,
                "risk_level": risk_level,
                "source": source,
                "source_reference": source_ref[:512],
                "original_label": orig_label[:64],
                "verification_status": ver_status[:64],
                "evidence": json.dumps(evidence_list),
                "first_seen": first_seen,
                "last_seen": last_seen,
                "imported_at": now,
            }
        )
        existing_index[ndom] = (-1, "confirmed_phishing", source, ver_status)
        imported_count += 1
        if len(inserts) >= 5000 or len(updates) >= 1000:
            _flush_batches(db, inserts, updates)

    if inserts or updates:
        _flush_batches(db, inserts, updates)

    return total_rows, imported_count, updated_count, skipped_count


def import_phishtank(
    db: OrmSession,
    brand_records: list[dict],
    *,
    data_dir: Path = DEFAULT_RAW_DATA_DIR,
    download: bool = False,
    existing_index: dict[str, tuple[int, str, str, str]] | None = None,
) -> dict:
    started_at = _now_utc()
    env_path = os.getenv("PHISHTANK_CSV_PATH", "").strip()
    csv_path: Path | None = Path(env_path) if env_path else None
    download_warning: str | None = None

    if download:
        try:
            csv_path = download_phishtank_file(data_dir)
        except FeedUnavailableError as exc:
            cached = data_dir / "phishtank" / "online-valid.csv"
            if cached.is_file():
                csv_path = cached
                download_warning = f"{exc}; imported cached local copy instead."
            else:
                return _record_import_run(
                    db, source="phishtank", status=exc.status, dataset_file=None,
                    error_message=str(exc), started_at=started_at,
                )

    if csv_path is None:
        candidate = data_dir / "phishtank" / "online-valid.csv"
        if candidate.is_file():
            csv_path = candidate

    if csv_path is None or not csv_path.is_file():
        return _record_import_run(
            db, source="phishtank", status="unavailable", dataset_file=None,
            error_message="PhishTank CSV not found locally and download was not performed.",
            started_at=started_at,
        )

    if existing_index is None:
        existing_index = _load_existing_index(db)

    try:
        with csv_path.open("r", newline="", encoding="utf-8-sig", errors="replace") as f:
            reader = csv.DictReader(f)
            cols = {c.strip() for c in (reader.fieldnames or [])}
            if not {"url", "verified"} <= cols:
                raise ValueError(f"PhishTank CSV schema mismatch: found {sorted(cols)}")

            def _gen():
                for row in reader:
                    ver = (row.get("verified") or "").strip().lower() == "yes"
                    online = (row.get("online") or "").strip().lower()
                    target = (row.get("target") or "").strip()
                    detail_url = (row.get("phish_detail_url") or "").strip()
                    phish_id = (row.get("phish_id") or "").strip()
                    yield {
                        "url": row.get("url") or "",
                        "verified": ver,
                        "target": target,
                        "source_reference": detail_url or f"https://phishtank.org/phish_detail.php?phish_id={phish_id}",
                        "original_label": f"verified={row.get('verified', '')};online={online}",
                        "verification_status": "verified" if ver else "unverified",
                        "first_seen": _parse_iso_datetime(row.get("submission_time")),
                        "last_seen": _parse_iso_datetime(row.get("verification_time")),
                        "evidence": [
                            f"PhishTank entry #{phish_id} (verified={row.get('verified', '')}, online={online}, target={target or 'Other'})."
                        ],
                    }

            total_rows, imported_count, updated_count, skipped_count = _import_phishing_feed_rows(
                db,
                source="phishtank",
                rows_iter=_gen(),
                brand_records=brand_records,
                existing_index=existing_index,
            )
    except Exception as exc:
        db.rollback()
        return _record_import_run(
            db, source="phishtank", status="failed", dataset_file=str(csv_path),
            error_message=str(exc), started_at=started_at,
        )

    return _record_import_run(
        db,
        source="phishtank",
        status="partial" if download_warning else "success",
        dataset_file=str(csv_path),
        total_rows=total_rows,
        imported_count=imported_count,
        updated_count=updated_count,
        skipped_count=skipped_count,
        error_message=download_warning,
        started_at=started_at,
    )


def import_openphish(
    db: OrmSession,
    brand_records: list[dict],
    *,
    data_dir: Path = DEFAULT_RAW_DATA_DIR,
    download: bool = False,
    existing_index: dict[str, tuple[int, str, str, str]] | None = None,
) -> dict:
    started_at = _now_utc()
    env_path = os.getenv("OPENPHISH_FEED_PATH", "").strip()
    feed_path: Path | None = Path(env_path) if env_path else None
    download_warning: str | None = None

    if download:
        try:
            feed_path = download_openphish_file(data_dir)
        except FeedUnavailableError as exc:
            cached = data_dir / "openphish" / "feed.txt"
            if cached.is_file():
                feed_path = cached
                download_warning = f"{exc}; imported cached local copy instead."
            else:
                return _record_import_run(
                    db, source="openphish", status=exc.status, dataset_file=None,
                    error_message=str(exc), started_at=started_at,
                )

    if feed_path is None:
        candidate = data_dir / "openphish" / "feed.txt"
        if candidate.is_file():
            feed_path = candidate

    if feed_path is None or not feed_path.is_file():
        return _record_import_run(
            db, source="openphish", status="unavailable", dataset_file=None,
            error_message="OpenPhish feed file not found locally and download was not performed.",
            started_at=started_at,
        )

    if existing_index is None:
        existing_index = _load_existing_index(db)

    try:
        lines = [
            line.strip()
            for line in feed_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

        def _gen():
            for url in lines:
                yield {
                    "url": url,
                    "verified": False,
                    "target": None,
                    "source_reference": OPENPHISH_FEED_URL,
                    "original_label": "openphish_community_feed",
                    "verification_status": "community_feed",
                    "evidence": ["Listed in OpenPhish free community phishing feed."],
                }

        total_rows, imported_count, updated_count, skipped_count = _import_phishing_feed_rows(
            db,
            source="openphish",
            rows_iter=_gen(),
            brand_records=brand_records,
            existing_index=existing_index,
        )
    except Exception as exc:
        db.rollback()
        return _record_import_run(
            db, source="openphish", status="failed", dataset_file=str(feed_path),
            error_message=str(exc), started_at=started_at,
        )

    return _record_import_run(
        db,
        source="openphish",
        status="partial" if download_warning else "success",
        dataset_file=str(feed_path),
        total_rows=total_rows,
        imported_count=imported_count,
        updated_count=updated_count,
        skipped_count=skipped_count,
        error_message=download_warning,
        started_at=started_at,
    )


def run_dataset_import(
    *,
    sources: list[str] | tuple[str, ...] = ALL_SOURCES,
    download: bool = False,
    data_dir: Path = DEFAULT_RAW_DATA_DIR,
    tranco_max_rows: int | None = None,
    brand_records: list[dict] | None = None,
    db: OrmSession | None = None,
) -> dict:
    """Run import across requested sources in deterministic precedence order."""
    from .url_analyzer import DEFAULT_BRAND_RECORDS

    brands = brand_records if brand_records is not None else DEFAULT_BRAND_RECORDS
    requested = [s for s in ALL_SOURCES if s in set(sources)]
    if not requested:
        raise ValueError(f"Select at least one valid source from {ALL_SOURCES}")

    def _execute(session: OrmSession) -> dict:
        existing_index = _load_existing_index(session)
        runs: list[dict] = []
        for source in requested:
            if source == "tranco":
                runs.append(
                    import_tranco(
                        session,
                        data_dir=data_dir,
                        download=download,
                        max_rows=tranco_max_rows,
                        existing_index=existing_index,
                    )
                )
            elif source == "typosquatting":
                runs.append(
                    import_typosquatting(
                        session,
                        brands,
                        data_dir=data_dir,
                        download=download,
                        existing_index=existing_index,
                    )
                )
            elif source == "phishtank":
                runs.append(
                    import_phishtank(
                        session,
                        brands,
                        data_dir=data_dir,
                        download=download,
                        existing_index=existing_index,
                    )
                )
            elif source == "openphish":
                runs.append(
                    import_openphish(
                        session,
                        brands,
                        data_dir=data_dir,
                        download=download,
                        existing_index=existing_index,
                    )
                )
        return {
            "ok": any(r["status"] in {"success", "partial"} for r in runs),
            "runs": runs,
            "total_imported": sum(r["imported_count"] for r in runs),
            "total_updated": sum(r["updated_count"] for r in runs),
            "total_skipped": sum(r["skipped_count"] for r in runs),
        }

    if db is not None:
        return _execute(db)
    with DefaultSession() as session:
        return _execute(session)

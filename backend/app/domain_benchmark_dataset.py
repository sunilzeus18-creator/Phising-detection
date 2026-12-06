"""Provide balanced Genuine and Fake domain benchmark samples from the domain intelligence DB/CSVs."""

from __future__ import annotations

import csv
import os
import random
from pathlib import Path
from threading import RLock
from typing import TypedDict

from sqlalchemy import func, select

from .dataset_importer import DEFAULT_RAW_DATA_DIR
from .domain_classifier import normalize_domain_full
from .storage import DomainIntelligence, Session

SAMPLE_SIZE_PER_LABEL = 500
FAKE_CLASSIFICATIONS = (
    "confirmed_phishing",
    "typosquatting",
    "homograph",
    "combo_squatting",
    "brand_impersonation",
)


class DomainBenchmarkRecord(TypedDict):
    id: str
    modality: str
    domain: str
    url: str
    ground_truth: str
    classification: str
    brand_name: str | None
    legitimate_domain: str | None
    verification_status: str
    source_dataset: str


class DomainDataset(TypedDict):
    samples: dict[str, list[DomainBenchmarkRecord]]
    counts: dict[str, int]


class DomainDatasetUnavailableError(Exception):
    pass


class DomainDatasetFormatError(Exception):
    pass


_cached_key: tuple | None = None
_cached_dataset: DomainDataset | None = None
_cache_lock = RLock()


def _csv_override_path() -> Path | None:
    configured = os.getenv("PHISHGUARD_DOMAIN_BENCHMARK_CSV", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return None


def _load_from_csv(path: Path) -> DomainDataset:
    if not path.is_file():
        raise DomainDatasetUnavailableError("Configured domain benchmark CSV was not found.")
    rng = random.Random(42)
    reservoirs: dict[str, list[dict]] = {"genuine": [], "fake": []}
    counts = {"genuine": 0, "fake": 0}
    try:
        with path.open("r", newline="", encoding="utf-8-sig", errors="replace") as f:
            reader = csv.DictReader(f)
            cols = {c.strip() for c in (reader.fieldnames or [])}
            domain_col = "Domain" if "Domain" in cols else "domain" if "domain" in cols else None
            label_col = "Label" if "Label" in cols else "class" if "class" in cols else "label" if "label" in cols else None
            if not domain_col or not label_col:
                raise DomainDatasetFormatError("Domain benchmark CSV must include domain and label/class columns.")
            for row in reader:
                raw_dom = (row.get(domain_col) or "").strip()
                raw_lbl = (row.get(label_col) or "").strip().lower()
                if not raw_dom:
                    continue
                if raw_lbl in {"benign", "legit", "nottypo", "genuine", "legitimate", "0"}:
                    gt = "genuine"
                    cls = "legitimate"
                elif raw_lbl in {"malicious", "typo", "dga", "phishing", "fake", "1"}:
                    gt = "fake"
                    cls = "typosquatting" if raw_lbl == "typo" else "confirmed_phishing"
                else:
                    continue
                try:
                    norm = normalize_domain_full(raw_dom)
                except ValueError:
                    continue
                ndom = str(norm["normalized_domain"])
                counts[gt] += 1
                seen = counts[gt]
                entry = {"domain": ndom, "classification": cls}
                res = reservoirs[gt]
                if len(res) < SAMPLE_SIZE_PER_LABEL:
                    res.append(entry)
                else:
                    idx = rng.randrange(seen)
                    if idx < SAMPLE_SIZE_PER_LABEL:
                        res[idx] = entry
    except (DomainDatasetFormatError, DomainDatasetUnavailableError):
        raise
    except Exception as exc:
        raise DomainDatasetFormatError(f"Failed reading domain benchmark CSV: {exc}") from exc

    if not counts["genuine"] or not counts["fake"]:
        raise DomainDatasetFormatError("Domain benchmark CSV must contain both genuine and fake records.")

    samples: dict[str, list[DomainBenchmarkRecord]] = {"genuine": [], "fake": []}
    for gt, entries in reservoirs.items():
        for i, item in enumerate(entries, start=1):
            dom = item["domain"]
            samples[gt].append(
                {
                    "id": f"dom-{gt}-{i:04d}",
                    "modality": "domains",
                    "domain": dom,
                    "url": f"https://{dom}",
                    "ground_truth": gt,
                    "classification": item["classification"],
                    "brand_name": None,
                    "legitimate_domain": dom if gt == "genuine" else None,
                    "verification_status": "dataset_labeled",
                    "source_dataset": path.name,
                }
            )
    return {"samples": samples, "counts": counts}


def _load_from_raw_datasets_dir(raw_dir: Path) -> DomainDataset | None:
    proc_csv = raw_dir / "typosquatting" / "processed_dataframe.csv"
    pt_csv = raw_dir / "phishtank" / "online-valid.csv"
    if not proc_csv.is_file() and not pt_csv.is_file():
        return None
    if proc_csv.is_file():
        return _load_from_csv(proc_csv)
    return None


def _load_from_db() -> DomainDataset | None:
    try:
        with Session() as db:
            genuine_count = int(
                db.scalar(
                    select(func.count(DomainIntelligence.id)).where(
                        DomainIntelligence.classification == "legitimate"
                    )
                )
                or 0
            )
            fake_count = int(
                db.scalar(
                    select(func.count(DomainIntelligence.id)).where(
                        DomainIntelligence.classification.in_(FAKE_CLASSIFICATIONS)
                    )
                )
                or 0
            )
            if genuine_count == 0 or fake_count == 0:
                return None

            # Fetch genuine samples across Tranco and cybers3clab legit
            half = SAMPLE_SIZE_PER_LABEL // 2
            tranco_rows = db.scalars(
                select(DomainIntelligence)
                .where(
                    DomainIntelligence.classification == "legitimate",
                    DomainIntelligence.source == "tranco",
                )
                .order_by(DomainIntelligence.id.asc())
                .limit(half)
            ).all()
            other_legit_rows = db.scalars(
                select(DomainIntelligence)
                .where(
                    DomainIntelligence.classification == "legitimate",
                    DomainIntelligence.source != "tranco",
                )
                .order_by(DomainIntelligence.id.asc())
                .limit(SAMPLE_SIZE_PER_LABEL - len(tranco_rows))
            ).all()
            genuine_rows = [*tranco_rows, *other_legit_rows]
            if len(genuine_rows) < SAMPLE_SIZE_PER_LABEL:
                extra = db.scalars(
                    select(DomainIntelligence)
                    .where(DomainIntelligence.classification == "legitimate")
                    .order_by(DomainIntelligence.id.desc())
                    .limit(SAMPLE_SIZE_PER_LABEL - len(genuine_rows))
                ).all()
                seen_ids = {r.id for r in genuine_rows}
                genuine_rows.extend(r for r in extra if r.id not in seen_ids)

            # Fetch fake samples across confirmed_phishing (with brand targets prioritized) and typosquatting
            phish_branded = db.scalars(
                select(DomainIntelligence)
                .where(
                    DomainIntelligence.classification == "confirmed_phishing",
                    DomainIntelligence.brand_name.is_not(None),
                )
                .order_by(DomainIntelligence.id.asc())
                .limit(half // 2)
            ).all()
            phish_other = db.scalars(
                select(DomainIntelligence)
                .where(
                    DomainIntelligence.classification == "confirmed_phishing",
                    DomainIntelligence.brand_name.is_(None),
                )
                .order_by(DomainIntelligence.id.asc())
                .limit(half - len(phish_branded))
            ).all()
            typo_rows = db.scalars(
                select(DomainIntelligence)
                .where(
                    DomainIntelligence.classification.in_(
                        ("typosquatting", "homograph", "combo_squatting", "brand_impersonation")
                    )
                )
                .order_by(DomainIntelligence.id.asc())
                .limit(SAMPLE_SIZE_PER_LABEL - len(phish_branded) - len(phish_other))
            ).all()
            fake_rows = [*phish_branded, *phish_other, *typo_rows]
            if len(fake_rows) < SAMPLE_SIZE_PER_LABEL:
                extra_fake = db.scalars(
                    select(DomainIntelligence)
                    .where(DomainIntelligence.classification.in_(FAKE_CLASSIFICATIONS))
                    .order_by(DomainIntelligence.id.desc())
                    .limit(SAMPLE_SIZE_PER_LABEL - len(fake_rows))
                ).all()
                seen_fids = {r.id for r in fake_rows}
                fake_rows.extend(r for r in extra_fake if r.id not in seen_fids)

            # Deterministic interleave so consecutive clicks cycle across sources/types
            rng = random.Random(42)
            rng.shuffle(genuine_rows)
            rng.shuffle(fake_rows)

            def _to_records(rows: list[DomainIntelligence], gt: str) -> list[DomainBenchmarkRecord]:
                out: list[DomainBenchmarkRecord] = []
                for idx, row in enumerate(rows, start=1):
                    out.append(
                        {
                            "id": f"dom-{gt}-{idx:04d}",
                            "modality": "domains",
                            "domain": row.normalized_domain,
                            "url": f"https://{row.normalized_domain}",
                            "ground_truth": gt,
                            "classification": row.classification,
                            "brand_name": row.brand_name,
                            "legitimate_domain": row.legitimate_domain,
                            "verification_status": row.verification_status,
                            "source_dataset": row.source,
                        }
                    )
                return out

            return {
                "samples": {
                    "genuine": _to_records(genuine_rows, "genuine"),
                    "fake": _to_records(fake_rows, "fake"),
                },
                "counts": {"genuine": genuine_count, "fake": fake_count},
            }
    except Exception:
        return None


def load_domain_dataset() -> DomainDataset:
    global _cached_key, _cached_dataset

    with _cache_lock:
        override = _csv_override_path()
        if override is not None:
            stat = override.stat() if override.is_file() else None
            key = ("csv", str(override), stat.st_mtime_ns if stat else 0, stat.st_size if stat else 0)
            if _cached_key == key and _cached_dataset is not None:
                return _cached_dataset
            dataset = _load_from_csv(override)
            _cached_key = key
            _cached_dataset = dataset
            return dataset

        # Prefer the populated domain_intelligence database
        try:
            with Session() as db:
                max_id = db.scalar(select(func.max(DomainIntelligence.id))) or 0
                total = db.scalar(select(func.count(DomainIntelligence.id))) or 0
        except Exception:
            max_id, total = 0, 0

        if total > 0:
            key = ("db", int(max_id), int(total))
            if _cached_key == key and _cached_dataset is not None:
                return _cached_dataset
            dataset = _load_from_db()
            if dataset is not None:
                _cached_key = key
                _cached_dataset = dataset
                return dataset

        raw_dataset = _load_from_raw_datasets_dir(DEFAULT_RAW_DATA_DIR)
        if raw_dataset is not None:
            return raw_dataset

        raise DomainDatasetUnavailableError(
            "Domain dataset is unavailable. Import domain intelligence datasets or set PHISHGUARD_DOMAIN_BENCHMARK_CSV."
        )

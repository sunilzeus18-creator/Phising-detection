"""Reservoir-sample a balanced URL benchmark set from the configured CSV."""

from __future__ import annotations

import csv
import os
import random
import re
from pathlib import Path
from threading import RLock
from typing import TypedDict

CSV_NAME = "new_data_urls.csv"
SAMPLE_SIZE_PER_LABEL = 1000
MAX_DATASET_BYTES = 100_000_000
_PROTOCOL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


class UrlRecord(TypedDict):
    id: str
    modality: str
    url: str
    original_url: str
    status: int
    ground_truth: str
    source_dataset: str


class UrlDataset(TypedDict):
    samples: dict[str, list[UrlRecord]]
    counts: dict[str, int]
    invalid_rows: int
    unknown_label_rows: int


class UrlDatasetUnavailableError(Exception):
    pass


class UrlDatasetFormatError(Exception):
    pass


_cached_signature: tuple[str, int, int] | None = None
_cached_dataset: UrlDataset | None = None
_cache_lock = RLock()


def dataset_path() -> Path:
    configured = os.getenv("PHISHGUARD_URL_BENCHMARK_CSV")
    if configured:
        return Path(configured).expanduser().resolve()
    return (Path.home() / "Downloads" / "archive-3" / CSV_NAME).resolve()


def normalize_url(value: str) -> str:
    candidate = value.strip()
    if candidate.startswith("//"):
        return f"https:{candidate}"
    if _PROTOCOL_RE.match(candidate):
        return candidate
    return f"https://{candidate}"


def _read_dataset(path: Path, signature: tuple[str, int, int]) -> UrlDataset:
    rng = random.Random(42)
    reservoirs: dict[str, list[tuple[int, str]]] = {"genuine": [], "fake": []}
    counts = {"genuine": 0, "fake": 0}
    invalid_rows = 0
    unknown_label_rows = 0

    try:
        with path.open("r", newline="", encoding="utf-8-sig") as source:
            reader = csv.DictReader(source)
            columns = {column.strip() for column in (reader.fieldnames or [])}
            missing = {"url", "status"} - columns
            if missing:
                raise UrlDatasetFormatError(
                    "URL benchmark CSV is missing required columns: "
                    + ", ".join(sorted(missing))
                )

            for row_number, row in enumerate(reader, start=2):
                values = {
                    (key or "").strip(): (value or "").strip()
                    for key, value in row.items()
                }
                raw_url = values.get("url", "")
                raw_status = values.get("status", "")
                if raw_status not in {"0", "1"}:
                    unknown_label_rows += 1
                    continue
                if not raw_url:
                    invalid_rows += 1
                    continue

                label = "genuine" if raw_status == "1" else "fake"
                counts[label] += 1
                seen = counts[label]
                reservoir = reservoirs[label]
                entry = (row_number, raw_url)
                if len(reservoir) < SAMPLE_SIZE_PER_LABEL:
                    reservoir.append(entry)
                else:
                    replacement_index = rng.randrange(seen)
                    if replacement_index < SAMPLE_SIZE_PER_LABEL:
                        reservoir[replacement_index] = entry
    except UnicodeDecodeError as exc:
        raise UrlDatasetFormatError("URL benchmark CSV must be UTF-8 encoded.") from exc
    except csv.Error as exc:
        raise UrlDatasetFormatError("URL benchmark CSV could not be parsed.") from exc
    except OSError as exc:
        raise UrlDatasetUnavailableError("URL benchmark CSV could not be read.") from exc

    samples: dict[str, list[UrlRecord]] = {"genuine": [], "fake": []}
    for label, entries in reservoirs.items():
        for sample_index, (row_number, original_url) in enumerate(sorted(entries), start=1):
            samples[label].append(
                {
                    "id": f"url-{label}-{sample_index:04d}",
                    "modality": "urls",
                    "url": normalize_url(original_url),
                    "original_url": original_url,
                    "status": 1 if label == "genuine" else 0,
                    "ground_truth": label,
                    "source_dataset": path.name,
                }
            )

    return {
        "samples": samples,
        "counts": counts,
        "invalid_rows": invalid_rows,
        "unknown_label_rows": unknown_label_rows,
    }


def load_url_dataset() -> UrlDataset:
    global _cached_signature, _cached_dataset

    with _cache_lock:
        path = dataset_path()
        try:
            stat = path.stat()
        except OSError as exc:
            raise UrlDatasetUnavailableError(
                "URL benchmark dataset is unavailable. Configure PHISHGUARD_URL_BENCHMARK_CSV."
            ) from exc
        if stat.st_size > MAX_DATASET_BYTES:
            raise UrlDatasetFormatError("URL benchmark CSV exceeds the 100 MB limit.")

        signature = (str(path), stat.st_mtime_ns, stat.st_size)
        if _cached_signature == signature and _cached_dataset is not None:
            return _cached_dataset

        dataset = _read_dataset(path, signature)
        if not dataset["counts"]["genuine"] or not dataset["counts"]["fake"]:
            raise UrlDatasetFormatError("URL benchmark CSV must contain both status 1 and status 0 records.")

        _cached_signature = signature
        _cached_dataset = dataset
        return dataset

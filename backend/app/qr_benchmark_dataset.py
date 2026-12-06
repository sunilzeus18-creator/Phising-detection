"""Read labeled QR samples and their images directly from the supplied ZIP."""

from __future__ import annotations

import csv
import io
import os
import re
import zipfile
from pathlib import Path, PurePosixPath
from threading import RLock
from typing import TypedDict

ARCHIVE_NAME = "PhishGuard_QR_Dataset_2000.zip"
MAX_ARCHIVE_BYTES = 250_000_000
MAX_UNCOMPRESSED_BYTES = 250_000_000
MAX_ARCHIVE_MEMBERS = 10_000
MAX_METADATA_BYTES = 5_000_000
MAX_IMAGE_BYTES = 5_000_000
_SAMPLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


class QrRecord(TypedDict):
    id: str
    modality: str
    ground_truth: str
    main_label: str
    category: str
    payload_type: str
    decoded_payload: str
    verification_status: str
    source: str
    is_real_world_malware: str
    notes: str
    image_path: str
    download_filename: str


class QrDataset(TypedDict):
    samples: dict[str, list[QrRecord]]
    by_id: dict[str, QrRecord]
    counts: dict[str, int]
    source_dataset: str


class QrDatasetUnavailableError(Exception):
    pass


class QrDatasetFormatError(Exception):
    pass


_cached_signature: tuple[str, int, int] | None = None
_cached_dataset: QrDataset | None = None
_cache_lock = RLock()


def dataset_path() -> Path:
    configured = os.getenv("PHISHGUARD_QR_BENCHMARK_ZIP")
    if configured:
        return Path(configured).expanduser().resolve()
    return (Path.home() / "Downloads" / ARCHIVE_NAME).resolve()


def _safe_archive_path(value: str, root: str) -> str:
    candidate = PurePosixPath(value)
    if (
        not value
        or candidate.is_absolute()
        or any(part in {"", ".", ".."} for part in candidate.parts)
    ):
        raise QrDatasetFormatError("QR metadata contains an unsafe image path.")
    if candidate.suffix.casefold() != ".png":
        raise QrDatasetFormatError("QR benchmark samples must reference PNG images.")
    archive_path = f"{root}/{candidate.as_posix()}" if root else candidate.as_posix()
    if root and not archive_path.startswith(f"{root}/"):
        raise QrDatasetFormatError("QR image path is outside the dataset folder.")
    return archive_path


def _read_dataset(path: Path) -> QrDataset:
    try:
        with zipfile.ZipFile(path, "r") as archive:
            members = archive.infolist()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise QrDatasetFormatError("QR benchmark ZIP contains too many files.")
            if len({member.filename for member in members}) != len(members):
                raise QrDatasetFormatError("QR benchmark ZIP contains duplicate file paths.")
            if sum(member.file_size for member in members) > MAX_UNCOMPRESSED_BYTES:
                raise QrDatasetFormatError("QR benchmark ZIP exceeds the expanded size limit.")

            metadata_files = [
                member for member in members
                if PurePosixPath(member.filename).name.casefold() == "metadata.csv"
            ]
            if len(metadata_files) != 1:
                raise QrDatasetFormatError("QR benchmark ZIP must contain one metadata.csv.")
            metadata_file = metadata_files[0]
            if metadata_file.file_size > MAX_METADATA_BYTES:
                raise QrDatasetFormatError("QR benchmark metadata exceeds the size limit.")
            root_path = PurePosixPath(metadata_file.filename).parent
            if root_path.is_absolute() or any(
                part in {"", ".", ".."} for part in root_path.parts
            ):
                raise QrDatasetFormatError("QR metadata has an unsafe archive path.")
            root = "" if root_path.as_posix() == "." else root_path.as_posix()
            image_members = {member.filename: member for member in members}
            text = archive.read(metadata_file).decode("utf-8-sig")
            reader = csv.DictReader(io.StringIO(text, newline=""))
            required = {
                "sample_id",
                "image_png",
                "main_label",
                "category",
                "payload_type",
                "decoded_payload",
                "verification_status",
                "source",
                "is_real_world_malware",
                "notes",
            }
            if not reader.fieldnames or not required.issubset(
                {field.strip() for field in reader.fieldnames}
            ):
                raise QrDatasetFormatError(
                    "QR benchmark metadata is missing required columns."
                )

            samples: dict[str, list[QrRecord]] = {
                "genuine": [],
                "malicious": [],
            }
            by_id: dict[str, QrRecord] = {}
            for row in reader:
                values = {
                    (key or "").strip(): (value or "").strip()
                    for key, value in row.items()
                }
                sample_id = values.get("sample_id", "")
                label = values.get("main_label", "").casefold()
                if not _SAMPLE_ID_RE.fullmatch(sample_id):
                    raise QrDatasetFormatError("QR metadata contains an invalid sample ID.")
                if sample_id in by_id:
                    raise QrDatasetFormatError("QR metadata contains duplicate sample IDs.")
                if label not in samples:
                    raise QrDatasetFormatError(
                        "QR main_label values must be genuine or malicious."
                    )

                image_path = _safe_archive_path(values.get("image_png", ""), root)
                image_member = image_members.get(image_path)
                if image_member is None or image_member.is_dir():
                    raise QrDatasetFormatError(
                        f"PNG image for QR sample {sample_id} is missing."
                    )
                if image_member.file_size > MAX_IMAGE_BYTES:
                    raise QrDatasetFormatError(
                        f"PNG image for QR sample {sample_id} exceeds the size limit."
                    )
                record: QrRecord = {
                    "id": sample_id,
                    "modality": "qr_codes",
                    "ground_truth": label,
                    "main_label": label,
                    "category": values["category"],
                    "payload_type": values["payload_type"],
                    "decoded_payload": values["decoded_payload"],
                    "verification_status": values["verification_status"],
                    "source": values["source"],
                    "is_real_world_malware": values["is_real_world_malware"],
                    "notes": values["notes"],
                    "image_path": image_path,
                    "download_filename": f"qr-{label}-{sample_id}.png",
                }
                by_id[sample_id] = record
                samples[label].append(record)
    except (QrDatasetFormatError, QrDatasetUnavailableError):
        raise
    except UnicodeDecodeError as exc:
        raise QrDatasetFormatError("QR benchmark metadata must be UTF-8 encoded.") from exc
    except (csv.Error, zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        raise QrDatasetFormatError("QR benchmark ZIP or metadata could not be parsed.") from exc
    except OSError as exc:
        raise QrDatasetUnavailableError("QR benchmark ZIP could not be read.") from exc

    if not samples["genuine"] or not samples["malicious"]:
        raise QrDatasetFormatError(
            "QR benchmark ZIP must contain both genuine and malicious samples."
        )
    return {
        "samples": samples,
        "by_id": by_id,
        "counts": {label: len(records) for label, records in samples.items()},
        "source_dataset": path.name,
    }


def load_qr_dataset() -> QrDataset:
    global _cached_signature, _cached_dataset

    with _cache_lock:
        path = dataset_path()
        try:
            stat = path.stat()
        except OSError as exc:
            raise QrDatasetUnavailableError(
                "QR benchmark ZIP is unavailable. Configure PHISHGUARD_QR_BENCHMARK_ZIP."
            ) from exc
        if stat.st_size > MAX_ARCHIVE_BYTES:
            raise QrDatasetFormatError("QR benchmark ZIP exceeds the 250 MB limit.")

        signature = (str(path), stat.st_mtime_ns, stat.st_size)
        if _cached_signature == signature and _cached_dataset is not None:
            return _cached_dataset

        dataset = _read_dataset(path)
        _cached_signature = signature
        _cached_dataset = dataset
        return dataset


def read_qr_image(sample_id: str) -> tuple[QrRecord, bytes]:
    dataset = load_qr_dataset()
    record = dataset["by_id"].get(sample_id)
    if record is None:
        raise KeyError(sample_id)

    path = dataset_path()
    try:
        with zipfile.ZipFile(path, "r") as archive:
            image = archive.read(record["image_path"])
    except (KeyError, zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        raise QrDatasetFormatError(
            f"PNG image for QR sample {sample_id} could not be read."
        ) from exc
    except OSError as exc:
        raise QrDatasetUnavailableError("QR benchmark ZIP could not be read.") from exc
    if len(image) > MAX_IMAGE_BYTES or not image.startswith(b"\x89PNG\r\n\x1a\n"):
        raise QrDatasetFormatError(
            f"PNG image for QR sample {sample_id} is invalid."
        )
    return record, image

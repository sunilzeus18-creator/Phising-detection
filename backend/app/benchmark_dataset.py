"""Read the configured labeled message CSV for benchmark sample requests."""

from __future__ import annotations

import csv
import os
from pathlib import Path
from typing import TypedDict

CSV_NAME = "phishing_legit_dataset_KD_10000.csv"
REQUIRED_COLUMNS = {"text", "label", "phishing_type", "severity", "confidence"}
MAX_DATASET_BYTES = 50_000_000


class MessageRecord(TypedDict):
    id: str
    modality: str
    text: str
    label: int
    original_label: int
    ground_truth: str
    phishing_type: str
    severity: str
    confidence: str
    source_dataset: str


class DatasetUnavailableError(Exception):
    pass


class EmailDatasetUnavailableError(Exception):
    pass


class EmailDatasetFormatError(Exception):
    pass


def _format_eml_from_record(record: MessageRecord, email_index: int) -> dict:
    is_genuine = record["label"] == 0
    ground_truth = "genuine" if is_genuine else "fake"
    raw_text = record["text"].strip()
    lines = raw_text.splitlines()
    if lines and lines[0].lower().startswith("subject:"):
        subject = lines[0].split(":", 1)[1].strip() or "Project update"
        body = "\n".join(lines[1:]).lstrip() or raw_text
    else:
        subject = (
            "Team schedule update"
            if is_genuine
            else f"Urgent: {record['phishing_type'].replace('_', ' ').title()} alert"
        )
        body = raw_text

    if is_genuine:
        from_addr = "colleague@partner-org.example.test"
        reply_to = ""
        auth_results = "mx.partner-org.example.test; spf=pass; dkim=pass; dmarc=pass"
        headers = [
            f"From: Colleague <{from_addr}>",
            "To: recipient@partner-org.example.test",
            f"Subject: {subject}",
            f"Authentication-Results: {auth_results}",
        ]
    else:
        from_addr = "security-notice@account-alert.example.test"
        reply_to = "verify-desk@urgent-response.top"
        auth_results = "mx.example.test; spf=fail; dkim=fail; dmarc=fail"
        headers = [
            f"From: Security Notice <{from_addr}>",
            f"Reply-To: {reply_to}",
            "To: user@partner-org.example.test",
            f"Subject: {subject}",
            f"Authentication-Results: {auth_results}",
        ]

    headers.extend(
        [
            f"Message-ID: <{record['id']}-{email_index}@phishguard.example.test>",
            'Content-Type: text/plain; charset="utf-8"',
            "",
        ]
    )
    eml_content = "\r\n".join(headers) + body.replace("\r\n", "\n").replace("\n", "\r\n") + "\r\n"
    return {
        "id": f"eml-{ground_truth}-{email_index:05d}",
        "modality": "emails",
        "filename": f"{ground_truth}-email-{email_index:05d}.eml",
        "subject": subject,
        "from": from_addr,
        "reply_to": reply_to or from_addr,
        "authentication_status": "pass" if is_genuine else "fail",
        "ground_truth": ground_truth,
        "phishing_type": record["phishing_type"],
        "severity": record["severity"],
        "source_dataset": record["source_dataset"],
        "eml_content": eml_content,
    }


def build_email_pair_for_message(
    record: MessageRecord,
    records: list[MessageRecord],
) -> dict:
    """Pair a loaded message sample with a matching Genuine or Fake .eml from the dataset."""
    matching = [item for item in records if item["label"] == record["label"]]
    if not matching:
        matching = [record]
    try:
        pos = next(i for i, item in enumerate(matching) if item["id"] == record["id"])
        paired = matching[(pos + 1) % len(matching)]
    except StopIteration:
        paired = matching[0]
    try:
        email_index = int(paired["id"].split("-")[-1])
    except ValueError:
        email_index = 1
    return _format_eml_from_record(paired, email_index)


def load_email_dataset() -> dict:
    try:
        records = load_message_records()
    except DatasetUnavailableError as exc:
        raise EmailDatasetUnavailableError(str(exc)) from exc
    except DatasetFormatError as exc:
        raise EmailDatasetFormatError(str(exc)) from exc

    genuine_records = [r for r in records if r["label"] == 0]
    fake_records = [r for r in records if r["label"] == 1]
    if not genuine_records or not fake_records:
        raise EmailDatasetFormatError("Email benchmark dataset requires both genuine and fake records.")

    # Provide balanced 250 genuine / 250 fake email samples for rapid cycling and benchmark evaluation
    sample_cap = 250
    samples = {
        "genuine": [
            _format_eml_from_record(rec, idx)
            for idx, rec in enumerate(genuine_records[:sample_cap], start=1)
        ],
        "fake": [
            _format_eml_from_record(rec, idx)
            for idx, rec in enumerate(fake_records[:sample_cap], start=1)
        ],
    }
    return {
        "samples": samples,
        "counts": {"genuine": len(genuine_records), "fake": len(fake_records)},
        "source_dataset": records[0]["source_dataset"],
    }


class DatasetFormatError(Exception):
    pass


_cached_signature: tuple[str, int, int] | None = None
_cached_records: list[MessageRecord] | None = None


def dataset_path() -> Path:
    configured = os.getenv("PHISHGUARD_BENCHMARK_CSV")
    if configured:
        return Path(configured).expanduser().resolve()
    return (Path.home() / "Downloads" / "archive" / CSV_NAME).resolve()


def load_message_records() -> list[MessageRecord]:
    global _cached_signature, _cached_records

    path = dataset_path()
    try:
        stat = path.stat()
    except OSError as exc:
        raise DatasetUnavailableError(
            "Message benchmark dataset is unavailable. Configure PHISHGUARD_BENCHMARK_CSV."
        ) from exc
    if stat.st_size > MAX_DATASET_BYTES:
        raise DatasetFormatError("Message benchmark CSV exceeds the 50 MB limit.")

    signature = (str(path), stat.st_mtime_ns, stat.st_size)
    if _cached_signature == signature and _cached_records is not None:
        return _cached_records

    records: list[MessageRecord] = []
    try:
        with path.open("r", newline="", encoding="utf-8-sig") as source:
            reader = csv.DictReader(source)
            columns = {column.strip() for column in (reader.fieldnames or [])}
            missing = REQUIRED_COLUMNS - columns
            if missing:
                raise DatasetFormatError(
                    "Message benchmark CSV is missing required columns: "
                    + ", ".join(sorted(missing))
                )

            for row_number, row in enumerate(reader, start=2):
                values = {
                    (key or "").strip(): (value or "").strip()
                    for key, value in row.items()
                }
                text = values.get("text", "")
                raw_label = values.get("label", "")
                if not text:
                    raise DatasetFormatError(
                        f"Message benchmark CSV has empty text at row {row_number}."
                    )
                if raw_label not in {"0", "1"}:
                    raise DatasetFormatError(
                        f"Message benchmark CSV has unsupported label at row {row_number}."
                    )

                label = int(raw_label)
                records.append(
                    {
                        "id": f"msg-{row_number - 1:05d}",
                        "modality": "messages",
                        "text": text,
                        "label": label,
                        "original_label": label,
                        "ground_truth": "genuine" if label == 0 else "untrusted",
                        "phishing_type": values.get("phishing_type", ""),
                        "severity": values.get("severity", ""),
                        "confidence": values.get("confidence", ""),
                        "source_dataset": path.name,
                    }
                )
    except UnicodeDecodeError as exc:
        raise DatasetFormatError(
            "Message benchmark CSV must be UTF-8 encoded."
        ) from exc
    except csv.Error as exc:
        raise DatasetFormatError("Message benchmark CSV could not be parsed.") from exc
    except OSError as exc:
        raise DatasetUnavailableError("Message benchmark CSV could not be read.") from exc

    if not records:
        raise DatasetFormatError("Message benchmark CSV contains no records.")

    _cached_signature = signature
    _cached_records = records
    return records

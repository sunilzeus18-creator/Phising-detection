"""Reproducible, multilingual synthetic message dataset generation."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import unicodedata
import uuid
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Iterable

from faker import Faker

NAMESPACE = uuid.UUID("c1357b0a-e1da-48cc-8be8-8dc5dbb97168")
LANGUAGES = ("English", "Tamil", "Tanglish")
DATASET_SIZES = (1_000, 5_000, 10_000)
CSV_FIELDS = ("message_id", "message", "language", "category", "label", "source", "template_id")

# Each category has two paraphrased templates per supported language. URLs are
# restricted to the reserved example.test domain and are not live destinations.
TEMPLATES: dict[str, dict[str, tuple[str, str]]] = {
    "fake_bank_kyc": {
        "English": (
            "Bank notice: your KYC is incomplete. Verify now at {url} to avoid a service pause.",
            "Update your bank KYC today using {url}; your account review is pending.",
        ),
        "Tamil": (
            "வங்கி அறிவிப்பு: உங்கள் KYC முடிக்கப்படவில்லை. சேவை நிறுத்தத்தைத் தவிர்க்க {url} பார்க்கவும்.",
            "உங்கள் வங்கி KYC புதுப்பிப்பு நிலுவையில் உள்ளது. இன்று {url} வழியாக சரிபார்க்கவும்.",
        ),
        "Tanglish": (
            "Bank notice: unga KYC complete aagala. Service pause avoid panna {url} la verify pannunga.",
            "Unga bank KYC update pending; innikke {url} use panni update pannunga.",
        ),
    },
    "otp_harvesting": {
        "English": (
            "Your account verification is waiting. Send the OTP to our agent to continue.",
            "Support needs your OTP and PIN to confirm your identity; reply now.",
        ),
        "Tamil": (
            "உங்கள் கணக்கு சரிபார்ப்பு நிலுவையில் உள்ளது. தொடர OTP-ஐ எங்கள் முகவருக்கு அனுப்பவும்.",
            "அடையாளத்தை உறுதிப்படுத்த OTP மற்றும் PIN-ஐ இப்போது பதிலளிக்கவும்.",
        ),
        "Tanglish": (
            "Account verify pending. Continue panna OTP ah agent ku anuppunga.",
            "Identity confirm panna unga OTP and PIN ah ippo reply pannunga.",
        ),
    },
    "upi_scam": {
        "English": (
            "A UPI collect request is waiting. Approve it to receive your refund at {url}.",
            "Scan this QR to receive the payment; enter your UPI PIN to claim it.",
        ),
        "Tamil": (
            "UPI பணம் திரும்பப் பெற கோரிக்கை காத்திருக்கிறது. {url} இல் ஒப்புதல் அளிக்கவும்.",
            "பணம் பெற இந்த QR-ஐ ஸ்கேன் செய்து உங்கள் UPI PIN உள்ளிடவும்.",
        ),
        "Tanglish": (
            "UPI refund collect request pending. Amount receive panna {url} la approve pannunga.",
            "Payment receive panna QR scan panni UPI PIN enter pannunga.",
        ),
    },
    "fake_prize": {
        "English": (
            "Congratulations, you won a prize. Claim it today at {url}; a small processing fee applies.",
            "Your number was selected for a cash reward. Confirm your details at {url}.",
        ),
        "Tamil": (
            "வாழ்த்துகள், உங்களுக்கு பரிசு கிடைத்துள்ளது. இன்று {url} இல் கோரவும்; கட்டணம் பொருந்தும்.",
            "பரிசுத் தொகைக்கு உங்கள் எண் தேர்வு செய்யப்பட்டது. விவரங்களை {url} இல் உறுதிப்படுத்தவும்.",
        ),
        "Tanglish": (
            "Congrats, prize win pannirukeenga. Innaikke {url} la claim pannunga; processing fee irukku.",
            "Cash reward ku unga number select aachu. Details ah {url} la confirm pannunga.",
        ),
    },
    "courier_customs": {
        "English": (
            "Your parcel is held by customs. Pay the delivery fee at {url} to release it.",
            "Courier update: shipment is pending a customs charge. Resolve it at {url}.",
        ),
        "Tamil": (
            "சுங்கத்தில் உங்கள் பார்சல் நிறுத்தப்பட்டுள்ளது. விடுவிக்க {url} இல் கட்டணம் செலுத்தவும்.",
            "கூரியர் தகவல்: சுங்கக் கட்டணம் நிலுவையில் உள்ளது. {url} இல் தீர்க்கவும்.",
        ),
        "Tanglish": (
            "Unga parcel customs la hold aagiyirukku. Release panna {url} la delivery fee pay pannunga.",
            "Courier update: customs charge pending. {url} la settle pannunga.",
        ),
    },
    "fake_job_offer": {
        "English": (
            "Work from home and earn {amount} per day. Pay a registration fee at {url} to start.",
            "You are shortlisted for a remote job. Submit your details and deposit at {url}.",
        ),
        "Tamil": (
            "வீட்டிலிருந்து வேலை செய்து தினமும் {amount} சம்பாதிக்கலாம். பதிவு கட்டணத்திற்கு {url} செல்லவும்.",
            "தொலைவேலைக்கு நீங்கள் தேர்வு செய்யப்பட்டுள்ளீர்கள். விவரங்களை {url} இல் சமர்ப்பிக்கவும்.",
        ),
        "Tanglish": (
            "Work from home panni daily {amount} earn pannunga. Register fee ku {url} paarunga.",
            "Remote job ku shortlist aayirukeenga. Details and deposit ah {url} la submit pannunga.",
        ),
    },
    "account_suspension": {
        "English": (
            "Urgent: your account will be suspended within 24 hours. Restore access at {url}.",
            "Immediate action required: unusual activity detected. Confirm your account at {url}.",
        ),
        "Tamil": (
            "அவசரம்: 24 மணி நேரத்தில் உங்கள் கணக்கு முடக்கப்படும். அணுகலை {url} இல் மீட்டெடுக்கவும்.",
            "உடனடி நடவடிக்கை தேவை: கணக்கில் சந்தேக செயல்பாடு. {url} இல் உறுதிப்படுத்தவும்.",
        ),
        "Tanglish": (
            "Urgent: unga account 24 hours la suspend aagum. Access restore panna {url} use pannunga.",
            "Immediate action venum: account la unusual activity. {url} la confirm pannunga.",
        ),
    },
    "legitimate_bank": {
        "English": (
            "Your bank statement for this month is ready in the official app. No reply is needed.",
            "Bank service notice: the branch will open at 10 AM on {date}.",
        ),
        "Tamil": (
            "இந்த மாத வங்கி அறிக்கை அதிகாரப்பூர்வ செயலியில் தயாராக உள்ளது. பதில் தேவையில்லை.",
            "வங்கி சேவை அறிவிப்பு: கிளை {date} அன்று காலை 10 மணிக்கு திறக்கும்.",
        ),
        "Tanglish": (
            "Indha month bank statement official app la ready. Reply panna thevai illa.",
            "Bank service notice: branch {date} anikku kaalai 10 mani ku open aagum.",
        ),
    },
    "payment_confirmation": {
        "English": (
            "Payment of {amount} was received successfully. Reference {ref}; thank you.",
            "Your transfer of {amount} is complete. Keep reference {ref} for your records.",
        ),
        "Tamil": (
            "{amount} செலுத்துதல் வெற்றிகரமாகப் பெறப்பட்டது. குறிப்பு {ref}; நன்றி.",
            "{amount} பணப் பரிமாற்றம் முடிந்தது. உங்கள் பதிவுக்கு {ref} வைத்துக்கொள்ளவும்.",
        ),
        "Tanglish": (
            "{amount} payment successful ah receive aachu. Reference {ref}; nandri.",
            "Unga {amount} transfer complete. Records ku {ref} save pannunga.",
        ),
    },
    "college_announcement": {
        "English": (
            "College announcement: the library will close at 5 PM today. Please inform your class.",
            "Reminder: the department seminar begins at 11 AM in the main auditorium.",
        ),
        "Tamil": (
            "கல்லூரி அறிவிப்பு: நூலகம் இன்று மாலை 5 மணிக்கு மூடப்படும். வகுப்பில் தெரிவிக்கவும்.",
            "நினைவூட்டல்: துறை கருத்தரங்கம் காலை 11 மணிக்கு அரங்கில் தொடங்கும்.",
        ),
        "Tanglish": (
            "College announcement: library innikku evening 5 mani ku close aagum. Class la sollunga.",
            "Reminder: department seminar 11 AM ku main auditorium la start aagum.",
        ),
    },
    "delivery_update": {
        "English": (
            "Delivery update: your order is out for delivery and should arrive today.",
            "Your parcel was delivered to the reception desk. No action is required.",
        ),
        "Tamil": (
            "விநியோகத் தகவல்: உங்கள் ஆர்டர் இன்று வந்து சேரும்.",
            "உங்கள் பார்சல் வரவேற்பில் வழங்கப்பட்டது. எந்த நடவடிக்கையும் தேவையில்லை.",
        ),
        "Tanglish": (
            "Delivery update: unga order delivery ku kelambiduchu, innikku vandhudum.",
            "Unga parcel reception la deliver panniyachu. Action edhuvum thevai illa.",
        ),
    },
    "business_communication": {
        "English": (
            "Hello {name}, the meeting notes are ready. Please review them before our call.",
            "Team update: the project review is scheduled for {date}. Please share your agenda.",
        ),
        "Tamil": (
            "வணக்கம் {name}, கூட்டக் குறிப்புகள் தயார். அழைப்புக்கு முன் பாருங்கள்.",
            "குழு தகவல்: திட்ட ஆய்வு {date} அன்று நடக்கும். உங்கள் நிகழ்ச்சி நிரலைப் பகிரவும்.",
        ),
        "Tanglish": (
            "Vanakkam {name}, meeting notes ready. Call ku munnaadi review pannunga.",
            "Team update: project review {date} nadakkum. Agenda share pannunga.",
        ),
    },
}

SPAM_CATEGORIES = (
    "fake_bank_kyc",
    "otp_harvesting",
    "upi_scam",
    "fake_prize",
    "courier_customs",
    "fake_job_offer",
    "account_suspension",
)
HAM_CATEGORIES = (
    "legitimate_bank",
    "payment_confirmation",
    "college_announcement",
    "delivery_update",
    "business_communication",
)


def canonical_message(text: str) -> str:
    return " ".join(unicodedata.normalize("NFC", text).casefold().split())


def deduplicate_messages(rows: Iterable[dict]) -> tuple[list[dict], int]:
    """Keep the first normalized message and report how many duplicates were removed."""
    unique: list[dict] = []
    seen: set[str] = set()
    duplicates = 0
    for row in rows:
        key = canonical_message(str(row.get("message", "")))
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        unique.append(row)
    return unique, duplicates


def validate_dataset(rows: Iterable[dict]) -> dict:
    records = list(rows)
    if not records:
        raise ValueError("Dataset must contain at least one message")
    missing = [
        row.get("message_id", f"row-{index}")
        for index, row in enumerate(records)
        if any(not str(row.get(field, "")).strip() for field in ("message_id", "message", "language", "category", "label", "source"))
    ]
    if missing:
        raise ValueError(f"Dataset contains missing required values in {len(missing)} row(s)")
    labels = Counter(str(row["label"]).upper() for row in records)
    if set(labels) != {"HAM", "SPAM"}:
        raise ValueError("Dataset must contain both HAM and SPAM labels")
    if len(labels) != 2 or min(labels.values()) == 0:
        raise ValueError("Dataset must contain both HAM and SPAM labels")
    ids = [str(row["message_id"]) for row in records]
    if len(ids) != len(set(ids)):
        raise ValueError("Dataset contains duplicate message IDs")
    messages = [canonical_message(str(row["message"])) for row in records]
    if len(messages) != len(set(messages)):
        raise ValueError("Dataset contains duplicate messages")
    return {
        "row_count": len(records),
        "label_distribution": dict(labels),
        "language_distribution": dict(Counter(str(row["language"]) for row in records)),
        "duplicate_messages": 0,
    }


def _render_template(template: str, fake: Faker, rng: random.Random, reference: str) -> str:
    url = f"https://secure-update.example.test/{rng.choice(('verify', 'notice', 'track', 'claim'))}/{reference[:8]}"
    values = {
        "name": fake.first_name(),
        "amount": f"Rs. {rng.randint(500, 25000):,}",
        "date": fake.date_between(start_date=date(2025, 1, 1), end_date=date(2027, 12, 31)).strftime("%d %b"),
        "ref": reference[:12].upper(),
        "url": url,
    }
    return f"{template.format(**values)} Ref: {reference[:12].upper()}."


def generate_dataset(
    output_path: str | Path,
    count: int = 5_000,
    seed: int = 42,
    spam_ratio: float = 0.5,
) -> dict:
    if not isinstance(count, int) or count < 2:
        raise ValueError("count must be an integer of at least 2")
    if not 0.05 <= spam_ratio <= 0.95:
        raise ValueError("spam_ratio must be between 0.05 and 0.95")

    rng = random.Random(seed)
    fake = Faker("en_IN")
    fake.seed_instance(seed)
    spam_count = max(1, min(count - 1, round(count * spam_ratio)))
    labels = ["SPAM"] * spam_count + ["HAM"] * (count - spam_count)
    rng.shuffle(labels)
    languages = [LANGUAGES[index % len(LANGUAGES)] for index in range(count)]
    rng.shuffle(languages)

    rows = []
    for index, (label, language) in enumerate(zip(labels, languages)):
        category = rng.choice(SPAM_CATEGORIES if label == "SPAM" else HAM_CATEGORIES)
        template_index = rng.randrange(2)
        template = TEMPLATES[category][language][template_index]
        message_id = uuid.uuid5(NAMESPACE, f"{seed}:{index}").hex
        reference = hashlib.sha256(f"{seed}:{index}".encode("utf-8")).hexdigest()[:16]
        rows.append(
            {
                "message_id": message_id,
                "message": _render_template(template, fake, rng, reference),
                "language": language,
                "category": category,
                "label": label,
                "source": "synthetic_faker",
                "template_id": f"{category}:{template_index}",
            }
        )

    validation = validate_dataset(rows)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    metadata = {
        **validation,
        "seed": seed,
        "spam_ratio": spam_count / count,
        "category_distribution": dict(Counter(row["category"] for row in rows)),
        "source": "synthetic_faker",
        "dataset_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "path": str(path),
    }
    path.with_suffix(".metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, choices=DATASET_SIZES, default=5_000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--spam-ratio", type=float, default=0.5)
    parser.add_argument("--output", type=Path, default=Path("artifacts/ml/messages.csv"))
    args = parser.parse_args()
    print(json.dumps(generate_dataset(args.output, args.count, args.seed, args.spam_ratio), indent=2))


if __name__ == "__main__":
    main()

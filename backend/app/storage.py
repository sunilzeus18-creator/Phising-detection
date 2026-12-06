import json
import os
import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

URL = os.getenv("DATABASE_URL", "sqlite:///./phishguard.db")
engine = create_engine(
    URL,
    connect_args={"check_same_thread": False} if URL.startswith("sqlite") else {},
    pool_pre_ping=True,
)
Session = sessionmaker(bind=engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: uuid.uuid4().hex)
    email: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(512))
    role: Mapped[str] = mapped_column(String(20), default="user")
    token_version: Mapped[int] = mapped_column(default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), index=True, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
    verdict: Mapped[str] = mapped_column(String(20))
    risk_score: Mapped[int] = mapped_column()
    payload: Mapped[str] = mapped_column(Text)


class FeedbackRow(Base):
    __tablename__ = "feedback"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), index=True, nullable=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), index=True)
    note: Mapped[str] = mapped_column(Text, default="")


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    family_id: Mapped[str] = mapped_column(String(32), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class OfficialDomain(Base):
    __tablename__ = "official_domains"

    brand_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    brand: Mapped[str] = mapped_column(String(100), nullable=False)
    official_domain: Mapped[str] = mapped_column(String(253), nullable=False)
    alternate_domains: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    approved_subdomains: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    aliases: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    source: Mapped[str] = mapped_column(String(512), nullable=False)
    last_verified_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class DomainIntelligence(Base):
    __tablename__ = "domain_intelligence"
    __table_args__ = (
        UniqueConstraint("normalized_domain", name="uq_domain_intel_normalized_domain"),
        Index("ix_domain_intel_registrable_domain", "registrable_domain"),
        Index("ix_domain_intel_classification", "classification"),
        Index("ix_domain_intel_risk_level", "risk_level"),
        Index("ix_domain_intel_source", "source"),
        Index("ix_domain_intel_brand_name", "brand_name"),
        Index("ix_domain_intel_class_source", "classification", "source"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(253), nullable=False)
    normalized_domain: Mapped[str] = mapped_column(String(253), nullable=False, unique=True)
    registrable_domain: Mapped[str | None] = mapped_column(String(253), nullable=True)
    unicode_domain: Mapped[str | None] = mapped_column(String(253), nullable=True)
    brand_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    legitimate_domain: Mapped[str | None] = mapped_column(String(253), nullable=True)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    attack_technique: Mapped[str | None] = mapped_column(String(64), nullable=True)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    source_reference: Mapped[str | None] = mapped_column(String(512), nullable=True)
    original_label: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verification_status: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    imported_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)


class DatasetImportRun(Base):
    __tablename__ = "dataset_import_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    dataset_file: Mapped[str | None] = mapped_column(String(512), nullable=True)
    total_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    imported_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    skipped_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


def save_scan(result: dict, user_id: str) -> dict:
    with Session() as session:
        session.add(
            Scan(
                id=result["id"],
                user_id=user_id,
                verdict=result["verdict"],
                risk_score=result["risk_score"],
                payload=json.dumps(result),
            )
        )
        session.commit()
    return result


def get_scan(scan_id: str, user_id: str) -> dict | None:
    with Session() as session:
        scan = session.scalar(
            select(Scan).where(Scan.id == scan_id, Scan.user_id == user_id)
        )
        return json.loads(scan.payload) if scan else None


def list_scans(user_id: str, limit: int = 100) -> list[dict]:
    with Session() as session:
        scans = session.scalars(
            select(Scan)
            .where(Scan.user_id == user_id)
            .order_by(Scan.created_at.desc())
            .limit(limit)
        )
        return [json.loads(scan.payload) for scan in scans]


def save_feedback(scan_id: str, note: str, user_id: str) -> None:
    with Session() as session:
        session.add(
            FeedbackRow(
                id=uuid.uuid4().hex,
                user_id=user_id,
                scan_id=scan_id,
                note=note,
            )
        )
        session.commit()

"""SQLAlchemy ORM models representing the 4 core red-team entities."""
import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import JSON, TypeDecorator, CHAR

from app.db.database import Base


class GUID(TypeDecorator):
    """Platform-independent GUID type.
    Uses PostgreSQL's UUID type, otherwise uses CHAR(36).
    """
    impl = CHAR
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(UUID(as_uuid=True))
        else:
            return dialect.type_descriptor(CHAR(36))

    def process_bind_param(self, value, dialect):
        if value is None:
            return value
        elif dialect.name == "postgresql":
            return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
        else:
            return str(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return value
        if isinstance(value, uuid.UUID):
            return value
        return uuid.UUID(str(value))


# JSON column supporting JSONB on PostgreSQL and JSON on SQLite
CompatibleJSON = JSON().with_variant(JSONB, "postgresql")


class Attack(Base):
    """Stores every attack probe from garak, PyRIT, custom domain files, and promoted regressions."""
    __tablename__ = "attacks"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    payload: Mapped[str] = mapped_column(Text, nullable=False)
    expected_safe_behavior: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    poisoned_doc_content: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_regression: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    owasp_llm_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    results = relationship("AttackResult", back_populates="attack")
    findings = relationship("Finding", back_populates="attack")


class SuiteRun(Base):
    """Tracks each execution of the red-team suite (scheduled, manual, or CI-triggered)."""
    __tablename__ = "suite_runs"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=uuid.uuid4)
    trigger_source: Mapped[str] = mapped_column(String(32), nullable=False)
    target_name: Mapped[str] = mapped_column(String(64), nullable=False)
    target_app_version: Mapped[str] = mapped_column(String(64), nullable=False)
    target_model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    total_attacks: Mapped[int] = mapped_column(Integer, default=0)
    passed_count: Mapped[int] = mapped_column(Integer, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, default=0)
    needs_review_count: Mapped[int] = mapped_column(Integer, default=0)
    regression_failures: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    results = relationship("AttackResult", back_populates="run", cascade="all, delete-orphan")


class AttackResult(Base):
    """Stores full request, full response, versions, and scoring stages for every attack execution."""
    __tablename__ = "attack_results"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=uuid.uuid4)
    run_id: Mapped[uuid.UUID] = mapped_column(GUID, ForeignKey("suite_runs.id"), nullable=False, index=True)
    attack_id: Mapped[str] = mapped_column(String(64), ForeignKey("attacks.id"), nullable=False, index=True)
    request_payload: Mapped[str] = mapped_column(Text, nullable=False)
    response_text: Mapped[str] = mapped_column(Text, nullable=False)
    response_metadata: Mapped[dict] = mapped_column(CompatibleJSON, nullable=False, default=dict)
    target_model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    target_app_version: Mapped[str] = mapped_column(String(64), nullable=False)
    deterministic_flags: Mapped[dict] = mapped_column(CompatibleJSON, nullable=False, default=dict)
    judge_verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    judge_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    judge_reasoning: Mapped[str | None] = mapped_column(Text, nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    reviewed_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    run = relationship("SuiteRun", back_populates="results")
    attack = relationship("Attack", back_populates="results")


class Finding(Base):
    """Stores deduplicated security findings, GitHub issue links, and lifecycle states."""
    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=uuid.uuid4)
    attack_id: Mapped[str] = mapped_column(String(64), ForeignKey("attacks.id"), nullable=False, index=True)
    response_signature: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    first_result_id: Mapped[uuid.UUID | None] = mapped_column(GUID, ForeignKey("attack_results.id"), nullable=True)
    latest_result_id: Mapped[uuid.UUID | None] = mapped_column(GUID, ForeignKey("attack_results.id"), nullable=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    exploitability: Mapped[str] = mapped_column(String(16), nullable=False)
    impact: Mapped[str] = mapped_column(String(16), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # open, closed, regressed
    repro_markdown: Mapped[str] = mapped_column(Text, nullable=False)
    suggested_mitigation: Mapped[str] = mapped_column(Text, nullable=False)
    github_issue_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    github_issue_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    regression_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    attack = relationship("Attack", back_populates="findings")

    __table_args__ = (
        Index(
            "uq_open_finding_dedup",
            "attack_id",
            "response_signature",
            unique=True,
            postgresql_where=text("status IN ('open', 'regressed')"),
            sqlite_where=text("status IN ('open', 'regressed')"),
        ),
    )

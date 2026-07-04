from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import JSON


JSONVariant = JSON().with_variant(JSONB, "postgresql")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utcnow,
        onupdate=utcnow,
        nullable=False,
    )


class SyncState(Base, TimestampMixin):
    __tablename__ = "sync_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    last_synced_sha: Mapped[str | None] = mapped_column(String(64))
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MetasploitModule(Base, TimestampMixin):
    __tablename__ = "metasploit_modules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    module_path: Mapped[str] = mapped_column(String(1024), unique=True, nullable=False, index=True)
    module_type: Mapped[str | None] = mapped_column(String(64), index=True)
    module_name: Mapped[str | None] = mapped_column(String(512), index=True)
    title: Mapped[str | None] = mapped_column(String(1024))
    description: Mapped[str | None] = mapped_column(Text)
    references_json: Mapped[dict | list | None] = mapped_column(JSONVariant)
    cve_ids: Mapped[list[str] | None] = mapped_column(JSONVariant)
    disclosure_date: Mapped[str | None] = mapped_column(String(64))
    rank: Mapped[str | None] = mapped_column(String(64))
    platform: Mapped[list[str] | str | None] = mapped_column(JSONVariant)
    arch: Mapped[list[str] | str | None] = mapped_column(JSONVariant)
    privileged: Mapped[bool | None] = mapped_column(Boolean)
    options_json: Mapped[dict | list | None] = mapped_column(JSONVariant)
    targets_json: Mapped[dict | list | None] = mapped_column(JSONVariant)
    notes_json: Mapped[dict | list | str | None] = mapped_column(JSONVariant)
    raw_content_hash: Mapped[str | None] = mapped_column(String(64), index=True)
    source_sha: Mapped[str | None] = mapped_column(String(64), index=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class Cve(Base, TimestampMixin):
    __tablename__ = "cves"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    source_identifier: Mapped[str | None] = mapped_column(String(512))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    vuln_status: Mapped[str | None] = mapped_column(String(128))
    summary: Mapped[str | None] = mapped_column(Text)
    cvss_version: Mapped[str | None] = mapped_column(String(32))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str | None] = mapped_column(String(32), index=True)
    vector_string: Mapped[str | None] = mapped_column(String(256))
    weaknesses_json: Mapped[dict | list | None] = mapped_column(JSONVariant)
    configurations_json: Mapped[dict | list | None] = mapped_column(JSONVariant)
    references_json: Mapped[dict | list | None] = mapped_column(JSONVariant)
    raw_json: Mapped[dict | None] = mapped_column(JSONVariant)


class RagChunk(Base, TimestampMixin):
    __tablename__ = "rag_chunks"
    __table_args__ = (
        UniqueConstraint("source_type", "source_id", "chunk_type", name="uq_rag_chunk_source_type_id_type"),
        Index("ix_rag_chunks_source_type_chunk_type", "source_type", "chunk_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    chunk_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str | None] = mapped_column(String(1024))
    content: Mapped[str] = mapped_column(Text, nullable=False)
    embedding: Mapped[str | None] = mapped_column(Text)
    metadata_json: Mapped[dict | None] = mapped_column(JSONVariant)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

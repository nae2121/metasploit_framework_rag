"""initial schema

Revision ID: 0001_initial
Revises:
Create Date: 2026-07-04
"""
import os

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    embedding_dimensions = int(os.getenv("EMBEDDING_DIMENSIONS", "1536"))
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")

    op.create_table(
        "sync_state",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_name", sa.String(length=128), nullable=False),
        sa.Column("last_synced_sha", sa.String(length=64), nullable=True),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("source_name"),
    )
    op.create_index("ix_sync_state_source_name", "sync_state", ["source_name"])

    op.create_table(
        "metasploit_modules",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("module_path", sa.String(length=1024), nullable=False),
        sa.Column("module_type", sa.String(length=64), nullable=True),
        sa.Column("module_name", sa.String(length=512), nullable=True),
        sa.Column("title", sa.String(length=1024), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("references_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("cve_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("disclosure_date", sa.String(length=64), nullable=True),
        sa.Column("rank", sa.String(length=64), nullable=True),
        sa.Column("platform", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("arch", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("privileged", sa.Boolean(), nullable=True),
        sa.Column("options_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("targets_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("notes_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("raw_content_hash", sa.String(length=64), nullable=True),
        sa.Column("source_sha", sa.String(length=64), nullable=True),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("module_path"),
    )
    op.create_index("ix_metasploit_modules_module_path", "metasploit_modules", ["module_path"])
    op.create_index("ix_metasploit_modules_module_type", "metasploit_modules", ["module_type"])
    op.create_index("ix_metasploit_modules_module_name", "metasploit_modules", ["module_name"])
    op.create_index("ix_metasploit_modules_raw_content_hash", "metasploit_modules", ["raw_content_hash"])
    op.create_index("ix_metasploit_modules_source_sha", "metasploit_modules", ["source_sha"])

    op.create_table(
        "cves",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("source_identifier", sa.String(length=512), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_modified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("vuln_status", sa.String(length=128), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("cvss_version", sa.String(length=32), nullable=True),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("severity", sa.String(length=32), nullable=True),
        sa.Column("vector_string", sa.String(length=256), nullable=True),
        sa.Column("weaknesses_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("configurations_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("references_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("raw_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("cve_id"),
    )
    op.create_index("ix_cves_cve_id", "cves", ["cve_id"])
    op.create_index("ix_cves_last_modified_at", "cves", ["last_modified_at"])
    op.create_index("ix_cves_severity", "cves", ["severity"])

    op.execute(
        f"""
        CREATE TABLE rag_chunks (
            id SERIAL PRIMARY KEY,
            source_type VARCHAR(64) NOT NULL,
            source_id VARCHAR(128) NOT NULL,
            chunk_type VARCHAR(64) NOT NULL,
            title VARCHAR(1024),
            content TEXT NOT NULL,
            embedding vector({embedding_dimensions}),
            metadata_json JSONB,
            content_hash VARCHAR(64) NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL,
            CONSTRAINT uq_rag_chunk_source_type_id_type UNIQUE (source_type, source_id, chunk_type)
        )
        """
    )
    op.create_index("ix_rag_chunks_source_type", "rag_chunks", ["source_type"])
    op.create_index("ix_rag_chunks_source_id", "rag_chunks", ["source_id"])
    op.create_index("ix_rag_chunks_chunk_type", "rag_chunks", ["chunk_type"])
    op.create_index("ix_rag_chunks_content_hash", "rag_chunks", ["content_hash"])
    op.create_index("ix_rag_chunks_source_type_chunk_type", "rag_chunks", ["source_type", "chunk_type"])


def downgrade() -> None:
    op.drop_table("rag_chunks")
    op.drop_table("cves")
    op.drop_table("metasploit_modules")
    op.drop_table("sync_state")

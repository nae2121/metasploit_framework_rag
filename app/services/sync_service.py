from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.db.models import Cve, MetasploitModule, RagChunk, SyncState
from app.schemas.sync import SyncCveResponse, SyncMetasploitResponse
from app.services.chunking_service import ChunkDocument, ChunkingService
from app.services.embedding_service import EmbeddingProvider, get_embedding_provider, serialize_embedding
from app.services.metasploit_git_service import ChangedModule, MetasploitGitService
from app.services.metasploit_parser import ParsedMetasploitModule, parse_metasploit_module
from app.services.nvd_client import NVDClient, normalize_nvd_cve
from app.services.rag_service import hash_chunk_content

logger = get_logger(__name__)


class SyncService:
    def __init__(
        self,
        db: Session,
        settings: Settings | None = None,
        embedding_provider: EmbeddingProvider | None = None,
        nvd_client: NVDClient | None = None,
        git_service: MetasploitGitService | None = None,
    ) -> None:
        self.db = db
        self.settings = settings or get_settings()
        self.embedding_provider = embedding_provider or get_embedding_provider(self.settings)
        self.nvd_client = nvd_client or NVDClient(self.settings)
        self.git_service = git_service or MetasploitGitService(self.settings)
        self.chunking_service = ChunkingService()

    def sync_metasploit(self) -> SyncMetasploitResponse:
        self.git_service.ensure_repository()
        current_sha = self.git_service.current_sha()
        state = self._sync_state("metasploit-framework")
        previous_sha = state.last_synced_sha
        logger.info("metasploit_sha_compare", extra={"previous_sha": previous_sha, "current_sha": current_sha})
        changes = self.git_service.changed_modules(previous_sha, current_sha)
        logger.info("metasploit_diff_modules", extra={"count": len(changes)})

        response = SyncMetasploitResponse(source="metasploit-framework", previous_sha=previous_sha, current_sha=current_sha)
        all_cve_ids: set[str] = set()
        for change in changes:
            if change.status == "D":
                response.deleted += 1
                self._mark_module_deleted(change.path)
                continue
            if change.status == "A":
                response.added += 1
            else:
                response.modified += 1
            try:
                content = self.git_service.read_file_at_sha(current_sha, change.path)
                parsed = parse_metasploit_module(content, change.path, current_sha)
                module = self._upsert_module(parsed)
                self.db.flush()
                response.created_chunks += self._upsert_chunks(self.chunking_service.build_module_chunks(module))
                response.processed_modules += 1
                all_cve_ids.update(parsed.cve_ids)
            except Exception as exc:
                response.parser_failures += 1
                logger.warning("metasploit_module_sync_failed", extra={"module_path": change.path, "error": str(exc)})

        response.extracted_cves = len(all_cve_ids)
        if all_cve_ids and self.settings.sync_nvd_on_metasploit:
            try:
                cve_response = self.sync_cves(sorted(all_cve_ids), commit=False)
                response.upserted_cves = cve_response.upserted_cves
                response.created_chunks += cve_response.created_chunks
            except Exception as exc:
                logger.warning("nvd_enrichment_skipped", extra={"error": str(exc), "cve_count": len(all_cve_ids)})

        state.last_synced_sha = current_sha
        state.last_synced_at = datetime.now(timezone.utc)
        self.db.commit()
        logger.info("metasploit_sync_complete", extra=response.model_dump())
        return response

    def sync_cves(self, cve_ids: list[str], commit: bool = True) -> SyncCveResponse:
        normalized_ids = _dedupe(cve_ids)
        records = self.nvd_client.get_cves_by_ids(normalized_ids)
        response = SyncCveResponse(requested_cves=len(normalized_ids), upserted_cves=0, created_chunks=0)
        for record in records:
            normalized = normalize_nvd_cve(record)
            if not normalized.get("cve_id"):
                continue
            cve = self._upsert_cve(normalized)
            self.db.flush()
            response.created_chunks += self._upsert_chunks(self.chunking_service.build_cve_chunks(cve))
            response.upserted_cves += 1
        state = self._sync_state("nvd")
        state.last_synced_at = datetime.now(timezone.utc)
        if commit:
            self.db.commit()
        logger.info("nvd_sync_complete", extra=response.model_dump())
        return response

    def _sync_state(self, source_name: str) -> SyncState:
        state = self.db.scalar(select(SyncState).where(SyncState.source_name == source_name))
        if state:
            return state
        state = SyncState(source_name=source_name)
        self.db.add(state)
        self.db.flush()
        return state

    def _upsert_module(self, parsed: ParsedMetasploitModule) -> MetasploitModule:
        module = self.db.scalar(select(MetasploitModule).where(MetasploitModule.module_path == parsed.module_path))
        if module is None:
            module = MetasploitModule(module_path=parsed.module_path)
            self.db.add(module)
        module.module_type = parsed.module_type
        module.module_name = parsed.module_name
        module.title = parsed.title
        module.description = parsed.description
        module.references_json = parsed.references
        module.cve_ids = parsed.cve_ids
        module.disclosure_date = parsed.disclosure_date
        module.rank = parsed.rank
        module.platform = parsed.platform
        module.arch = parsed.arch
        module.privileged = parsed.privileged
        module.options_json = parsed.options
        module.targets_json = parsed.targets
        module.notes_json = parsed.notes
        module.raw_content_hash = parsed.raw_content_hash
        module.source_sha = parsed.source_sha
        module.active = True
        return module

    def _mark_module_deleted(self, module_path: str) -> None:
        module = self.db.scalar(select(MetasploitModule).where(MetasploitModule.module_path == module_path))
        if module:
            module.active = False

    def _upsert_cve(self, normalized: dict[str, Any]) -> Cve:
        cve = self.db.scalar(select(Cve).where(Cve.cve_id == normalized["cve_id"]))
        if cve is None:
            cve = Cve(cve_id=normalized["cve_id"])
            self.db.add(cve)
        for field_name, value in normalized.items():
            if field_name != "cve_id":
                setattr(cve, field_name, value)
        return cve

    def _upsert_chunks(self, chunks: list[ChunkDocument]) -> int:
        if not chunks:
            return 0
        touched_types: set[str] = set()
        pending: list[tuple[ChunkDocument, RagChunk, str]] = []
        changed_count = 0
        for chunk in chunks:
            touched_types.add(chunk.chunk_type)
            content_digest = hash_chunk_content(chunk.content)
            existing = self.db.scalar(
                select(RagChunk).where(
                    RagChunk.source_type == chunk.source_type,
                    RagChunk.source_id == chunk.source_id,
                    RagChunk.chunk_type == chunk.chunk_type,
                )
            )
            if existing and existing.content_hash == content_digest:
                continue
            if existing is None:
                existing = RagChunk(
                    source_type=chunk.source_type,
                    source_id=chunk.source_id,
                    chunk_type=chunk.chunk_type,
                    content_hash=content_digest,
                    content=chunk.content,
                )
                self.db.add(existing)
            pending.append((chunk, existing, content_digest))

        if pending:
            embeddings = self.embedding_provider.embed_texts([chunk.content for chunk, _, _ in pending])
        else:
            embeddings = []

        for (chunk, existing, content_digest), embedding in zip(pending, embeddings, strict=True):
            existing.title = chunk.title
            existing.content = chunk.content
            existing.embedding = serialize_embedding(embedding)
            existing.metadata_json = chunk.metadata
            existing.content_hash = content_digest
            changed_count += 1

        source_type = chunks[0].source_type
        source_id = chunks[0].source_id
        old_chunks = self.db.scalars(
            select(RagChunk).where(RagChunk.source_type == source_type, RagChunk.source_id == source_id)
        )
        for old_chunk in old_chunks:
            if old_chunk.chunk_type not in touched_types:
                self.db.delete(old_chunk)
        return changed_count


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        normalized = value.upper()
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result

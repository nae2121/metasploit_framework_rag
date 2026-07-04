from __future__ import annotations

import hashlib
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import RagChunk
from app.schemas.rag import RagResult, RagSearchRequest, RagSearchResponse
from app.services.embedding_service import (
    EmbeddingProvider,
    cosine_similarity,
    deserialize_embedding,
    get_embedding_provider,
)


class RagService:
    def __init__(
        self,
        db: Session,
        embedding_provider: EmbeddingProvider | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.db = db
        self.settings = settings or get_settings()
        self.embedding_provider = embedding_provider or get_embedding_provider(self.settings)

    def search(self, request: RagSearchRequest) -> RagSearchResponse:
        query_embedding = self.embedding_provider.embed_text(request.query)
        statement = select(RagChunk)
        if request.source_types:
            statement = statement.where(RagChunk.source_type.in_(request.source_types))
        statement = statement.limit(self.settings.rag_candidate_limit)
        candidates = list(self.db.scalars(statement))
        filters = request.filters or {}
        scored: list[tuple[float, RagChunk]] = []
        for chunk in candidates:
            if not _metadata_matches(chunk.metadata_json or {}, filters):
                continue
            score = cosine_similarity(query_embedding, deserialize_embedding(chunk.embedding))
            scored.append((score, chunk))
        scored.sort(key=lambda item: item[0], reverse=True)
        results = [
            RagResult(
                chunk_id=str(chunk.id),
                source_type=chunk.source_type,
                source_id=chunk.source_id,
                chunk_type=chunk.chunk_type,
                title=chunk.title,
                content=chunk.content,
                score=round(float(score), 6),
                metadata=chunk.metadata_json or {},
            )
            for score, chunk in scored[: request.top_k]
        ]
        return RagSearchResponse(query=request.query, results=results)


def hash_chunk_content(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()


def _metadata_matches(metadata: dict[str, Any], filters: dict[str, Any]) -> bool:
    for key, expected in filters.items():
        if expected in (None, "", []):
            continue
        actual = metadata.get(key)
        if key == "cve_id":
            cve_ids = metadata.get("cve_ids") or []
            if actual != expected and expected not in cve_ids:
                return False
            continue
        if key == "keyword":
            haystack = " ".join(str(value) for value in metadata.values()).lower()
            if str(expected).lower() not in haystack:
                return False
            continue
        if isinstance(actual, list):
            if expected not in actual:
                return False
        elif actual != expected:
            return False
    return True

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security_policy import evaluate_learning_context_request
from app.db.models import Cve
from app.schemas.rag import (
    BuildContextRequest,
    BuildContextResponse,
    RagSearchRequest,
    RetrievedContextItem,
    SafetyPolicySchema,
)
from app.services.rag_service import RagService


class ContextBuilder:
    def __init__(self, db: Session, rag_service: RagService | None = None) -> None:
        self.db = db
        self.rag_service = rag_service or RagService(db)

    def build(self, request: BuildContextRequest) -> BuildContextResponse:
        cve_id = request.cve_id
        filters = {"cve_id": cve_id} if cve_id else {}
        search_response = self.rag_service.search(
            RagSearchRequest(
                query=request.input,
                top_k=request.max_chunks,
                source_types=["cve", "metasploit_module"],
                filters=filters,
            )
        )
        cve = self.db.scalar(select(Cve).where(Cve.cve_id == cve_id)) if cve_id else None
        summary = cve.summary if cve and cve.summary else _summary_from_results(search_response.results)
        safety = evaluate_learning_context_request(request.input)
        retrieved_context = [
            RetrievedContextItem(
                source_type=result.source_type,
                chunk_type=result.chunk_type,
                title=result.title,
                content=result.content,
                metadata=result.metadata,
            )
            for result in search_response.results
        ]
        agent_context = _build_agent_context(cve_id, summary or "", retrieved_context, safety.notes)
        return BuildContextResponse(
            cve_id=cve_id,
            summary=summary or "",
            retrieved_context=retrieved_context,
            safety_policy=SafetyPolicySchema(allowed=safety.allowed, notes=safety.notes),
            agent_context=agent_context,
        )


def _summary_from_results(results: list) -> str:
    for result in results:
        if result.chunk_type == "overview":
            return result.content[:1000]
    return results[0].content[:1000] if results else ""


def _build_agent_context(
    cve_id: str | None,
    summary: str,
    retrieved_context: list[RetrievedContextItem],
    safety_notes: list[str],
) -> str:
    sections = [
        "# CVE概要",
        f"CVE-ID: {cve_id or '未指定'}",
        summary or "保存済み概要はありません。",
        "",
        "# 取得コンテキスト",
    ]
    for item in retrieved_context:
        sections.extend(
            [
                f"## {item.source_type} / {item.chunk_type}",
                item.content,
                "",
            ]
        )
    sections.extend(
        [
            "# Docker学習ラボ化する際の注意",
            "対象製品・バージョン、攻撃成立条件、防御策、検証観点をDocker内部の閉じた学習環境向けに整理してください。",
            "",
            "# 安全制約",
            "\n".join(f"- {note}" for note in safety_notes),
        ]
    )
    return "\n".join(sections).strip()

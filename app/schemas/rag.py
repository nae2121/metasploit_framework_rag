from typing import Any

from pydantic import BaseModel, Field


class RagSearchRequest(BaseModel):
    query: str = Field(min_length=1)
    top_k: int = Field(default=8, ge=1, le=50)
    source_types: list[str] | None = None
    filters: dict[str, Any] | None = None


class RagResult(BaseModel):
    chunk_id: str
    source_type: str
    source_id: str
    chunk_type: str
    title: str | None = None
    content: str
    score: float
    metadata: dict[str, Any] = Field(default_factory=dict)


class RagSearchResponse(BaseModel):
    query: str
    results: list[RagResult]


class BuildContextRequest(BaseModel):
    input: str = Field(min_length=1)
    cve_id: str | None = None
    max_chunks: int = Field(default=10, ge=1, le=30)


class RetrievedContextItem(BaseModel):
    source_type: str
    chunk_type: str
    content: str
    title: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class SafetyPolicySchema(BaseModel):
    allowed: bool
    notes: list[str]


class BuildContextResponse(BaseModel):
    cve_id: str | None = None
    summary: str
    retrieved_context: list[RetrievedContextItem]
    safety_policy: SafetyPolicySchema
    agent_context: str

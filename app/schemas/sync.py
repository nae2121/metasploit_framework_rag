from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class SyncMetasploitResponse(BaseModel):
    source: str
    previous_sha: str | None = None
    current_sha: str | None = None
    added: int = 0
    modified: int = 0
    deleted: int = 0
    processed_modules: int = 0
    extracted_cves: int = 0
    upserted_cves: int = 0
    created_chunks: int = 0
    parser_failures: int = 0


class SyncCveRequest(BaseModel):
    cve_ids: list[str] = Field(min_length=1, max_length=100)


class SyncCveResponse(BaseModel):
    requested_cves: int
    upserted_cves: int
    created_chunks: int


class SyncRuntimeStatus(BaseModel):
    running: bool
    source: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    last_error: str | None = None
    last_result: dict[str, Any] | None = None


class SyncStatusResponse(BaseModel):
    runtime: SyncRuntimeStatus
    sync_state: list[dict[str, Any]]

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class ModuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    module_path: str
    module_type: str | None = None
    module_name: str | None = None
    title: str | None = None
    description: str | None = None
    references_json: Any = None
    cve_ids: list[str] | None = None
    disclosure_date: str | None = None
    rank: str | None = None
    platform: Any = None
    arch: Any = None
    privileged: bool | None = None
    options_json: Any = None
    targets_json: Any = None
    notes_json: Any = None
    raw_content_hash: str | None = None
    source_sha: str | None = None
    active: bool
    created_at: datetime
    updated_at: datetime


class ModuleListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    results: list[ModuleResponse]

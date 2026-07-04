from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class CveResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    cve_id: str
    source_identifier: str | None = None
    published_at: datetime | None = None
    last_modified_at: datetime | None = None
    vuln_status: str | None = None
    summary: str | None = None
    cvss_version: str | None = None
    cvss_score: float | None = None
    severity: str | None = None
    vector_string: str | None = None
    weaknesses_json: Any = None
    configurations_json: Any = None
    references_json: Any = None
    raw_json: Any = None
    created_at: datetime
    updated_at: datetime

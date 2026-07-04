from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

import httpx

from app.core.config import Settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class NVDClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._last_request_at = 0.0

    def get_cve_by_id(self, cve_id: str) -> dict[str, Any] | None:
        records = self.get_cves_by_ids([cve_id])
        return records[0] if records else None

    def get_cves_by_ids(self, cve_ids: list[str]) -> list[dict[str, Any]]:
        unique_ids = _dedupe_cves(cve_ids)
        records: list[dict[str, Any]] = []
        for batch_start in range(0, len(unique_ids), 100):
            batch = unique_ids[batch_start : batch_start + 100]
            data = self._request({"cveIds": ",".join(batch), "noRejected": ""})
            records.extend(item["cve"] for item in data.get("vulnerabilities", []) if "cve" in item)
        return records

    def get_modified_cves(self, start: datetime, end: datetime) -> list[dict[str, Any]]:
        params = {
            "lastModStartDate": _format_nvd_datetime(start),
            "lastModEndDate": _format_nvd_datetime(end),
            "resultsPerPage": "2000",
            "startIndex": "0",
            "noRejected": "",
        }
        records: list[dict[str, Any]] = []
        while True:
            data = self._request(params)
            records.extend(item["cve"] for item in data.get("vulnerabilities", []) if "cve" in item)
            start_index = int(data.get("startIndex", 0))
            per_page = int(data.get("resultsPerPage", 0))
            total = int(data.get("totalResults", 0))
            if start_index + per_page >= total or per_page == 0:
                break
            params["startIndex"] = str(start_index + per_page)
        return records

    def _request(self, params: dict[str, Any]) -> dict[str, Any]:
        headers = {"apiKey": self.settings.nvd_api_key} if self.settings.nvd_api_key else {}
        last_error: Exception | None = None
        for attempt in range(1, self.settings.nvd_max_retries + 1):
            self._respect_rate_limit()
            try:
                with httpx.Client(timeout=self.settings.nvd_timeout_seconds) as client:
                    response = client.get(self.settings.nvd_base_url, params=params, headers=headers)
                response.raise_for_status()
                return response.json()
            except Exception as exc:  # pragma: no cover - network behavior
                last_error = exc
                sleep_seconds = min(2**attempt, 30)
                logger.warning("nvd_request_failed", extra={"attempt": attempt, "error": str(exc)})
                time.sleep(sleep_seconds)
        raise RuntimeError(f"NVD request failed after retries: {last_error}")

    def _respect_rate_limit(self) -> None:
        elapsed = time.monotonic() - self._last_request_at
        wait = self.settings.effective_nvd_interval_seconds - elapsed
        if wait > 0:
            time.sleep(wait)
        self._last_request_at = time.monotonic()


def normalize_nvd_cve(cve: dict[str, Any]) -> dict[str, Any]:
    metrics = _best_cvss_metric(cve.get("metrics", {}))
    return {
        "cve_id": cve.get("id"),
        "source_identifier": cve.get("sourceIdentifier"),
        "published_at": _parse_datetime(cve.get("published")),
        "last_modified_at": _parse_datetime(cve.get("lastModified")),
        "vuln_status": cve.get("vulnStatus"),
        "summary": _english_description(cve.get("descriptions", [])),
        "cvss_version": metrics.get("version"),
        "cvss_score": metrics.get("baseScore"),
        "severity": metrics.get("baseSeverity"),
        "vector_string": metrics.get("vectorString"),
        "weaknesses_json": cve.get("weaknesses", []),
        "configurations_json": cve.get("configurations", []),
        "references_json": cve.get("references", []),
        "raw_json": cve,
    }


def _format_nvd_datetime(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    value = value.astimezone(timezone.utc)
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    normalized = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(normalized)
    except ValueError:
        return None


def _english_description(descriptions: list[dict[str, Any]]) -> str | None:
    for description in descriptions:
        if description.get("lang") == "en" and description.get("value"):
            return description["value"]
    return descriptions[0].get("value") if descriptions else None


def _best_cvss_metric(metrics: dict[str, Any]) -> dict[str, Any]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((entry for entry in entries if entry.get("type") == "Primary"), entries[0])
        cvss_data = primary.get("cvssData", {})
        return {
            "version": cvss_data.get("version"),
            "baseScore": cvss_data.get("baseScore"),
            "baseSeverity": cvss_data.get("baseSeverity") or primary.get("baseSeverity"),
            "vectorString": cvss_data.get("vectorString"),
        }
    return {}


def _dedupe_cves(cve_ids: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for cve_id in cve_ids:
        normalized = cve_id.upper()
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result

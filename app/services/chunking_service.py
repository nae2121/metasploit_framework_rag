from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from app.db.models import Cve, MetasploitModule


@dataclass(slots=True)
class ChunkDocument:
    source_type: str
    source_id: str
    chunk_type: str
    title: str
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)


class ChunkingService:
    def build_module_chunks(self, module: MetasploitModule) -> list[ChunkDocument]:
        source_id = str(module.id)
        cve_ids = module.cve_ids or []
        metadata = {
            "module_id": module.id,
            "module_path": module.module_path,
            "module_name": module.module_name,
            "module_type": module.module_type,
            "cve_ids": cve_ids,
        }
        chunks = [
            ChunkDocument(
                source_type="metasploit_module",
                source_id=source_id,
                chunk_type="overview",
                title=module.title or module.module_name or module.module_path,
                content="\n".join(
                    _non_empty(
                        [
                            f"Module: {module.module_name or module.module_path}",
                            f"Path: {module.module_path}",
                            f"Type: {module.module_type}",
                            f"CVE IDs: {', '.join(cve_ids) if cve_ids else 'none recorded'}",
                            f"Title: {module.title}",
                            f"Rank: {module.rank}",
                            f"Disclosure date: {module.disclosure_date}",
                            f"Description: {module.description}",
                        ]
                    )
                ),
                metadata=metadata,
            )
        ]
        if module.description:
            chunks.append(
                ChunkDocument(
                    "metasploit_module",
                    source_id,
                    "description",
                    module.title or module.module_path,
                    module.description,
                    metadata,
                )
            )
        if module.references_json:
            chunks.append(
                ChunkDocument(
                    "metasploit_module",
                    source_id,
                    "references",
                    f"References for {module.module_name or module.module_path}",
                    _references_to_text(module.references_json),
                    metadata,
                )
            )
        chunks.append(
            ChunkDocument(
                "metasploit_module",
                source_id,
                "attack_conditions",
                f"Attack conditions for {module.module_name or module.module_path}",
                "\n".join(
                    _non_empty(
                        [
                            f"Platform: {_to_text(module.platform)}",
                            f"Architecture: {_to_text(module.arch)}",
                            f"Privileged: {module.privileged}",
                            f"Targets: {_to_text(module.targets_json)}",
                            f"Options: {_to_text(module.options_json)}",
                            f"Notes: {_to_text(module.notes_json)}",
                            "This is metadata for controlled learning only; no execution steps or live targets are included.",
                        ]
                    )
                ),
                metadata,
            )
        )
        chunks.append(
            ChunkDocument(
                "metasploit_module",
                source_id,
                "lab_hint",
                f"Lab hint for {module.module_name or module.module_path}",
                _build_lab_hint(module),
                metadata,
            )
        )
        return [chunk for chunk in chunks if chunk.content.strip()]

    def build_cve_chunks(self, cve: Cve) -> list[ChunkDocument]:
        metadata = {
            "cve_id": cve.cve_id,
            "severity": cve.severity,
            "cvss_score": cve.cvss_score,
        }
        chunks = [
            ChunkDocument(
                "cve",
                cve.cve_id,
                "overview",
                cve.cve_id,
                "\n".join(
                    _non_empty(
                        [
                            f"CVE: {cve.cve_id}",
                            f"Summary: {cve.summary}",
                            f"Severity: {cve.severity}",
                            f"CVSS: {cve.cvss_score}",
                            f"Vector: {cve.vector_string}",
                            f"Published: {cve.published_at}",
                            f"Last modified: {cve.last_modified_at}",
                        ]
                    )
                ),
                metadata,
            ),
            ChunkDocument(
                "cve",
                cve.cve_id,
                "affected_versions",
                f"Affected products for {cve.cve_id}",
                _affected_to_text(cve.configurations_json),
                metadata,
            ),
            ChunkDocument(
                "cve",
                cve.cve_id,
                "weakness",
                f"Weaknesses for {cve.cve_id}",
                _weaknesses_to_text(cve.weaknesses_json),
                metadata,
            ),
            ChunkDocument(
                "cve",
                cve.cve_id,
                "references",
                f"References for {cve.cve_id}",
                _references_to_text(cve.references_json),
                metadata,
            ),
            ChunkDocument(
                "cve",
                cve.cve_id,
                "mitigation_hint",
                f"Mitigation hint for {cve.cve_id}",
                "NVDの情報だけでは修正手順が不十分な場合があります。vendor advisory、release notes、patch referenceを追加確認してください。攻撃実行手順は生成せず、防御・検証・学習環境化のための情報として扱います。",
                metadata,
            ),
        ]
        return [chunk for chunk in chunks if chunk.content.strip()]


def _non_empty(values: list[str | None]) -> list[str]:
    return [value for value in values if value and not value.endswith(": None")]


def _to_text(value: Any) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _references_to_text(references: Any) -> str:
    if not references:
        return ""
    if isinstance(references, dict) and "referenceData" in references:
        references = references["referenceData"]
    lines: list[str] = []
    if isinstance(references, list):
        for ref in references:
            if isinstance(ref, dict):
                url = ref.get("url") or ref.get("value") or ""
                tags = ref.get("tags") or ref.get("type") or ""
                lines.append(f"Reference: {url} {tags}".strip())
            else:
                lines.append(f"Reference: {ref}")
    else:
        lines.append(_to_text(references))
    return "\n".join(lines)


def _affected_to_text(configurations: Any) -> str:
    if not configurations:
        return "Affected product information is not available in the stored NVD configuration data."
    return "Affected CPE/configuration data:\n" + _to_text(configurations)


def _weaknesses_to_text(weaknesses: Any) -> str:
    if not weaknesses:
        return "Weakness/CWE information is not available in the stored NVD data."
    return "Weakness/CWE data:\n" + _to_text(weaknesses)


def _build_lab_hint(module: MetasploitModule) -> str:
    combined = " ".join(
        str(part or "")
        for part in (
            module.module_name,
            module.title,
            module.description,
            module.platform,
            module.options_json,
            module.targets_json,
        )
    ).lower()
    categories: list[str] = []
    keyword_map = {
        "web application": ("web", "http", "apache", "tomcat", "rails", "php", "wordpress"),
        "sql injection": ("sql injection", "sqli", "mysql", "postgres"),
        "path traversal": ("path traversal", "directory traversal", "../"),
        "authentication bypass": ("auth bypass", "authentication bypass", "unauthenticated"),
        "deserialization": ("deserial", "marshal", "pickle"),
        "file upload": ("upload", "multipart"),
        "remote code execution": ("rce", "remote code", "command injection"),
    }
    for category, keywords in keyword_map.items():
        if any(keyword in combined for keyword in keywords):
            categories.append(category)
    if not categories:
        categories.append("general vulnerability learning lab")
    return (
        "Docker学習環境化の観点: "
        + ", ".join(categories)
        + "。対象製品・バージョン、攻撃成立条件、防御策、検証観点を抽象化して扱い、Metasploit実行コードや外部ターゲット向け手順は含めません。"
    )

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from app.core.logging import get_logger

logger = get_logger(__name__)

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def extract_cve_ids(text: str | None) -> list[str]:
    if not text:
        return []
    seen: set[str] = set()
    result: list[str] = []
    for match in CVE_PATTERN.findall(text):
        cve_id = match.upper()
        if cve_id not in seen:
            seen.add(cve_id)
            result.append(cve_id)
    return result


def content_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()


@dataclass(slots=True)
class ParsedMetasploitModule:
    module_path: str
    module_type: str | None = None
    module_name: str | None = None
    title: str | None = None
    description: str | None = None
    references: list[dict[str, str]] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    disclosure_date: str | None = None
    rank: str | None = None
    platform: Any = None
    arch: Any = None
    privileged: bool | None = None
    options: Any = None
    targets: Any = None
    notes: Any = None
    raw_content_hash: str | None = None
    source_sha: str | None = None


def parse_metasploit_module(content: str, module_path: str, source_sha: str | None = None) -> ParsedMetasploitModule:
    parsed = ParsedMetasploitModule(
        module_path=module_path,
        module_type=_module_type_from_path(module_path),
        module_name=_module_name_from_path(module_path),
        raw_content_hash=content_hash(content),
        source_sha=source_sha,
    )
    try:
        parsed.title = _extract_field_string(content, "Name")
        parsed.description = _extract_field_string(content, "Description")
        parsed.references = _extract_references(content)
        parsed.disclosure_date = _extract_field_string(content, "DisclosureDate")
        parsed.rank = _extract_rank(content)
        parsed.platform = _extract_ruby_value(content, "Platform")
        parsed.arch = _extract_ruby_value(content, "Arch")
        parsed.privileged = _extract_bool_field(content, "Privileged")
        parsed.options = _extract_options(content)
        parsed.targets = _extract_targets(content)
        parsed.notes = _extract_notes(content)
        parsed.cve_ids = extract_cve_ids(
            content + "\n" + " ".join(_reference_cve_text(ref) for ref in parsed.references)
        )
    except Exception as exc:  # pragma: no cover - defensive fallback
        logger.warning("metasploit_parser_partial_failure", extra={"module_path": module_path, "error": str(exc)})
        parsed.cve_ids = extract_cve_ids(content)
    return parsed


def _module_type_from_path(module_path: str) -> str | None:
    parts = PurePosixPath(module_path).parts
    if len(parts) >= 2 and parts[0] == "modules":
        if parts[1] == "exploits":
            return "exploit"
        if parts[1] == "auxiliary":
            return "auxiliary"
    return None


def _module_name_from_path(module_path: str) -> str:
    path = PurePosixPath(module_path)
    if path.suffix == ".rb":
        path = path.with_suffix("")
    parts = path.parts
    if len(parts) >= 3 and parts[0] == "modules":
        prefix = "exploit" if parts[1] == "exploits" else parts[1]
        return "/".join((prefix, *parts[2:]))
    return "/".join(parts)


def _field_prefix(field_name: str) -> str:
    return rf"(?:(?:['\"]{re.escape(field_name)}['\"])|(?:\b{re.escape(field_name)}\b))\s*=>\s*"


def _extract_field_string(content: str, field_name: str) -> str | None:
    prefix = _field_prefix(field_name)

    heredoc = re.search(prefix + r"<<[-~]?['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?\s*\n(.*?)^\s*\1\b", content, re.S | re.M)
    if heredoc:
        return _clean_text(heredoc.group(2))

    percent = re.search(prefix + r"%[qQ]?\{", content, re.S)
    if percent:
        open_brace_index = percent.end() - 1
        extracted = _extract_balanced(content, open_brace_index, "{", "}")
        if extracted is not None:
            return _clean_text(extracted)

    quoted = re.search(prefix + r"(['\"])(.*?)\1", content, re.S)
    if quoted:
        return _clean_text(quoted.group(2))

    return None


def _extract_balanced(text: str, open_index: int, open_char: str, close_char: str) -> str | None:
    depth = 0
    escaped = False
    for index in range(open_index, len(text)):
        char = text[index]
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == open_char:
            depth += 1
            if depth == 1:
                start = index + 1
        elif char == close_char:
            depth -= 1
            if depth == 0:
                return text[start:index]
    return None


def _clean_text(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = re.sub(r"\s+", " ", value.strip())
    return cleaned or None


def _extract_references(content: str) -> list[dict[str, str]]:
    block = _extract_array_field(content, "References")
    if not block:
        return []
    references: list[dict[str, str]] = []
    for kind, value in re.findall(r"\[\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]\s*\]", block, re.S):
        references.append({"type": kind.upper(), "value": value.strip()})
    for cve in extract_cve_ids(block):
        if not any(ref.get("type") == "CVE" and ref.get("value", "").upper() == cve for ref in references):
            references.append({"type": "CVE", "value": cve})
    return references


def _reference_cve_text(reference: dict[str, str]) -> str:
    value = reference.get("value", "")
    if reference.get("type") == "CVE" and not value.upper().startswith("CVE-"):
        return f"CVE-{value}"
    return value


def _extract_array_field(content: str, field_name: str) -> str | None:
    match = re.search(_field_prefix(field_name) + r"\[", content, re.S)
    if not match:
        return None
    return _extract_balanced(content, match.end() - 1, "[", "]")


def _extract_hash_field(content: str, field_name: str) -> str | None:
    match = re.search(_field_prefix(field_name) + r"\{", content, re.S)
    if not match:
        return None
    return _extract_balanced(content, match.end() - 1, "{", "}")


def _extract_rank(content: str) -> str | None:
    rank_constant = re.search(r"\bRank\s*=\s*([A-Za-z]+Ranking)\b", content)
    if rank_constant:
        return rank_constant.group(1).replace("Ranking", "").lower()
    info_rank = _extract_field_string(content, "Rank")
    return info_rank


def _extract_ruby_value(content: str, field_name: str) -> Any:
    array = _extract_array_field(content, field_name)
    if array is not None:
        values = re.findall(r"['\"]([^'\"]+)['\"]", array)
        return values or _clean_text(array)
    quoted = _extract_field_string(content, field_name)
    if quoted is not None:
        return quoted
    symbol_match = re.search(_field_prefix(field_name) + r"([A-Za-z0-9_:]+)", content)
    if symbol_match:
        return symbol_match.group(1)
    return None


def _extract_bool_field(content: str, field_name: str) -> bool | None:
    match = re.search(_field_prefix(field_name) + r"(true|false)", content, re.IGNORECASE)
    if not match:
        return None
    return match.group(1).lower() == "true"


def _extract_options(content: str) -> dict[str, Any]:
    option_names: list[str] = []
    for option_match in re.finditer(r"(?:Opt\w+|Opt::[A-Za-z_]+)\.new\(\s*['\"]([^'\"]+)['\"]", content):
        option_names.append(option_match.group(1))
    for option_match in re.finditer(r"Opt::([A-Z0-9_]+)\(", content):
        option_names.append(option_match.group(1))
    for option_match in re.finditer(r"register_(?:advanced_)?options\(\s*\[(.*?)\]\s*(?:,|\))", content, re.S):
        for name in re.findall(r"['\"]([A-Z][A-Z0-9_]{1,40})['\"]", option_match.group(1)):
            option_names.append(name)
    return {"names": _dedupe(option_names)}


def _extract_targets(content: str) -> dict[str, Any]:
    block = _extract_array_field(content, "Targets")
    if not block:
        return {"names": []}
    names = re.findall(r"\[\s*['\"]([^'\"]+)['\"]\s*,", block)
    return {"names": _dedupe(names), "raw": _clean_text(block)}


def _extract_notes(content: str) -> dict[str, Any] | None:
    block = _extract_hash_field(content, "Notes")
    if not block:
        return None
    labels = re.findall(r"['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?\s*=>", block)
    return {"keys": _dedupe(labels), "raw": _clean_text(block)}


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        normalized = value.strip()
        if normalized and normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result

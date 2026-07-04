from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from app.core.config import Settings
from app.core.logging import get_logger

logger = get_logger(__name__)

TARGET_PREFIXES = ("modules/exploits/", "modules/auxiliary/")


@dataclass(frozen=True)
class ChangedModule:
    status: str
    path: str


class MetasploitGitService:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.repo_path = settings.metasploit_local_path

    def ensure_repository(self) -> None:
        if not self.repo_path.exists():
            self.repo_path.parent.mkdir(parents=True, exist_ok=True)
            logger.info("metasploit_clone_start", extra={"repo_url": self.settings.metasploit_repo_url})
            self._run(["git", "clone", self.settings.metasploit_repo_url, str(self.repo_path)], cwd=None)
        logger.info("metasploit_fetch_start", extra={"repo_path": str(self.repo_path)})
        self._run(["git", "fetch", "--all", "--prune"], cwd=self.repo_path)

    def current_sha(self) -> str:
        candidates = [
            f"origin/{self.settings.metasploit_branch}",
            "origin/master",
            "origin/main",
            "HEAD",
        ]
        for ref in candidates:
            try:
                return self._run(["git", "rev-parse", ref], cwd=self.repo_path).strip()
            except RuntimeError:
                continue
        raise RuntimeError("Could not resolve Metasploit repository current SHA")

    def changed_modules(self, previous_sha: str | None, current_sha: str) -> list[ChangedModule]:
        if not previous_sha:
            paths = self._run(
                ["git", "ls-tree", "-r", "--name-only", current_sha, "modules/exploits", "modules/auxiliary"],
                cwd=self.repo_path,
            ).splitlines()
            return [ChangedModule("A", path) for path in paths if self._is_target_module(path)]

        diff_output = self._run(
            ["git", "diff", "--name-status", f"{previous_sha}..{current_sha}", "--", "modules/"],
            cwd=self.repo_path,
        )
        changes: list[ChangedModule] = []
        for line in diff_output.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            status = parts[0]
            path = parts[-1]
            normalized_status = status[0]
            if self._is_target_module(path):
                changes.append(ChangedModule(normalized_status, path))
        return changes

    def read_file_at_sha(self, sha: str, module_path: str) -> str:
        return self._run(["git", "show", f"{sha}:{module_path}"], cwd=self.repo_path)

    @staticmethod
    def _is_target_module(path: str) -> bool:
        return path.endswith(".rb") and path.startswith(TARGET_PREFIXES)

    @staticmethod
    def _run(command: list[str], cwd: Path | None) -> str:
        completed = subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            raise RuntimeError(completed.stderr.strip() or completed.stdout.strip())
        return completed.stdout

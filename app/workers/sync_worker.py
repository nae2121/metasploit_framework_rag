from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock, Thread
from typing import Any

from app.core.logging import get_logger
from app.db.session import SessionLocal
from app.services.sync_service import SyncService

logger = get_logger(__name__)


@dataclass
class SyncRuntime:
    running: bool = False
    source: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    last_error: str | None = None
    last_result: dict[str, Any] | None = None
    lock: Lock = field(default_factory=Lock)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {
                "running": self.running,
                "source": self.source,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "last_error": self.last_error,
                "last_result": self.last_result,
            }


runtime = SyncRuntime()


def start_metasploit_sync_background() -> bool:
    with runtime.lock:
        if runtime.running:
            return False
        runtime.running = True
        runtime.source = "metasploit-framework"
        runtime.started_at = datetime.now(timezone.utc)
        runtime.finished_at = None
        runtime.last_error = None

    thread = Thread(target=_run_metasploit_sync, daemon=True)
    thread.start()
    return True


def _run_metasploit_sync() -> None:
    db = SessionLocal()
    try:
        result = SyncService(db).sync_metasploit()
        with runtime.lock:
            runtime.last_result = result.model_dump()
    except Exception as exc:  # pragma: no cover - background guard
        logger.exception("background_metasploit_sync_failed")
        db.rollback()
        with runtime.lock:
            runtime.last_error = str(exc)
    finally:
        db.close()
        with runtime.lock:
            runtime.running = False
            runtime.finished_at = datetime.now(timezone.utc)

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import SyncState
from app.db.session import get_db
from app.schemas.sync import (
    SyncCveRequest,
    SyncCveResponse,
    SyncMetasploitResponse,
    SyncStatusResponse,
)
from app.services.sync_service import SyncService
from app.workers.sync_worker import runtime

router = APIRouter(prefix="/sync", tags=["sync"])


@router.post("/metasploit", response_model=SyncMetasploitResponse)
def sync_metasploit(db: Session = Depends(get_db)) -> SyncMetasploitResponse:
    return SyncService(db).sync_metasploit()


@router.post("/cve", response_model=SyncCveResponse)
def sync_cve(request: SyncCveRequest, db: Session = Depends(get_db)) -> SyncCveResponse:
    return SyncService(db).sync_cves(request.cve_ids)


@router.get("/status", response_model=SyncStatusResponse)
def sync_status(db: Session = Depends(get_db)) -> SyncStatusResponse:
    states = list(db.scalars(select(SyncState).order_by(SyncState.source_name)))
    return SyncStatusResponse(
        runtime=runtime.snapshot(),
        sync_state=[
            {
                "source_name": state.source_name,
                "last_synced_sha": state.last_synced_sha,
                "last_synced_at": state.last_synced_at,
                "updated_at": state.updated_at,
            }
            for state in states
        ],
    )

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Cve
from app.db.session import get_db
from app.schemas.cve import CveResponse

router = APIRouter(prefix="/cves", tags=["cves"])


@router.get("/{cve_id}", response_model=CveResponse)
def get_cve(cve_id: str, db: Session = Depends(get_db)) -> Cve:
    cve = db.scalar(select(Cve).where(Cve.cve_id == cve_id.upper()))
    if not cve:
        raise HTTPException(status_code=404, detail="CVE not found")
    return cve

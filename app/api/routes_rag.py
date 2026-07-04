from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.rag import BuildContextRequest, BuildContextResponse, RagSearchRequest, RagSearchResponse
from app.services.context_builder import ContextBuilder
from app.services.rag_service import RagService

router = APIRouter(prefix="/rag", tags=["rag"])


@router.post("/search", response_model=RagSearchResponse)
def search_rag(request: RagSearchRequest, db: Session = Depends(get_db)) -> RagSearchResponse:
    return RagService(db).search(request)


@router.post("/build-context", response_model=BuildContextResponse)
def build_context(request: BuildContextRequest, db: Session = Depends(get_db)) -> BuildContextResponse:
    return ContextBuilder(db).build(request)

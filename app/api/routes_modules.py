from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import MetasploitModule
from app.db.session import get_db
from app.schemas.module import ModuleListResponse, ModuleResponse

router = APIRouter(prefix="/modules", tags=["modules"])


@router.get("", response_model=ModuleListResponse)
def list_modules(
    cve_id: str | None = None,
    module_type: str | None = None,
    keyword: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> ModuleListResponse:
    statement = select(MetasploitModule).where(MetasploitModule.active.is_(True))
    if module_type:
        statement = statement.where(MetasploitModule.module_type == module_type)
    if keyword:
        like = f"%{keyword}%"
        statement = statement.where(
            or_(
                MetasploitModule.module_path.ilike(like),
                MetasploitModule.module_name.ilike(like),
                MetasploitModule.title.ilike(like),
                MetasploitModule.description.ilike(like),
            )
        )
    modules = list(db.scalars(statement.order_by(MetasploitModule.module_path)))
    if cve_id:
        normalized = cve_id.upper()
        modules = [module for module in modules if normalized in (module.cve_ids or [])]
    total = len(modules)
    return ModuleListResponse(total=total, limit=limit, offset=offset, results=modules[offset : offset + limit])


@router.get("/{module_id}", response_model=ModuleResponse)
def get_module(module_id: int, db: Session = Depends(get_db)) -> MetasploitModule:
    module = db.get(MetasploitModule, module_id)
    if not module:
        raise HTTPException(status_code=404, detail="Module not found")
    return module

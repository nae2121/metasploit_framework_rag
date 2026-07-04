from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

from fastapi import FastAPI

from app.api.routes_cves import router as cves_router
from app.api.routes_health import router as health_router
from app.api.routes_modules import router as modules_router
from app.api.routes_rag import router as rag_router
from app.api.routes_sync import router as sync_router
from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.db.models import Base
from app.db.session import engine
from app.workers.sync_worker import start_metasploit_sync_background

configure_logging()
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    if settings.auto_create_tables:
        Base.metadata.create_all(bind=engine)
    if settings.enable_startup_sync:
        started = start_metasploit_sync_background()
        logger.info("startup_sync_requested", extra={"started": started})
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title=settings.app_name, lifespan=lifespan)
    app.include_router(health_router)
    app.include_router(modules_router)
    app.include_router(cves_router)
    app.include_router(rag_router)
    app.include_router(sync_router)
    return app


app = create_app()

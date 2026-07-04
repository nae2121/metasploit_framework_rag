from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.models import Base, RagChunk
from app.api.routes_rag import search_rag
from app.schemas.rag import RagSearchRequest
from app.services.embedding_service import DummyEmbeddingProvider, serialize_embedding
from app.services.rag_service import hash_chunk_content


def test_rag_search_api_with_dummy_embedding_and_filter() -> None:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    provider = DummyEmbeddingProvider(dimensions=1536)

    with TestingSession() as db:
        _add_chunk(
            db,
            provider,
            content="CVE-2021-41773 Apache path traversal attack conditions for a local Docker lab.",
            metadata={"cve_id": "CVE-2021-41773", "module_type": "exploit"},
        )
        _add_chunk(
            db,
            provider,
            content="CVE-2019-0708 Remote Desktop Services context.",
            metadata={"cve_id": "CVE-2019-0708", "module_type": "exploit"},
        )
        db.commit()

    with TestingSession() as db:
        response = search_rag(
            RagSearchRequest(
                query="apache path traversal",
                top_k=5,
                source_types=["cve"],
                filters={"cve_id": "CVE-2021-41773"},
            ),
            db,
        )
    assert len(response.results) == 1
    assert response.results[0].metadata["cve_id"] == "CVE-2021-41773"


def _add_chunk(db: Session, provider: DummyEmbeddingProvider, content: str, metadata: dict) -> None:
    db.add(
        RagChunk(
            source_type="cve",
            source_id=metadata["cve_id"],
            chunk_type="overview",
            title=metadata["cve_id"],
            content=content,
            embedding=serialize_embedding(provider.embed_text(content)),
            metadata_json=metadata,
            content_hash=hash_chunk_content(content),
        )
    )

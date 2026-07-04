from app.db.models import Cve, MetasploitModule
from app.services.chunking_service import ChunkingService


def test_module_overview_chunk_is_created() -> None:
    module = MetasploitModule(
        id=1,
        module_path="modules/exploits/unix/webapp/apache_path.rb",
        module_type="exploit",
        module_name="exploit/unix/webapp/apache_path",
        title="Apache Path Traversal",
        description="Path traversal in Apache.",
        cve_ids=["CVE-2021-41773"],
        active=True,
    )
    chunks = ChunkingService().build_module_chunks(module)
    overview = [chunk for chunk in chunks if chunk.chunk_type == "overview"]
    assert overview
    assert "CVE-2021-41773" in overview[0].content


def test_cve_overview_chunk_is_created() -> None:
    cve = Cve(
        cve_id="CVE-2021-41773",
        summary="Path traversal and file disclosure vulnerability.",
        severity="HIGH",
        cvss_score=7.5,
    )
    chunks = ChunkingService().build_cve_chunks(cve)
    overview = [chunk for chunk in chunks if chunk.chunk_type == "overview"]
    assert overview
    assert "Path traversal" in overview[0].content

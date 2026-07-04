from app.services.metasploit_parser import extract_cve_ids


def test_extract_single_cve() -> None:
    assert extract_cve_ids("Apache issue CVE-2021-41773") == ["CVE-2021-41773"]


def test_extract_multiple_cves() -> None:
    text = "CVE-2021-41773 and cve-2019-0708 are both mentioned."
    assert extract_cve_ids(text) == ["CVE-2021-41773", "CVE-2019-0708"]


def test_extract_deduplicates_cves() -> None:
    text = "CVE-2019-0708 cve-2019-0708 CVE-2019-0708"
    assert extract_cve_ids(text) == ["CVE-2019-0708"]


def test_extract_ignores_non_cve_strings() -> None:
    assert extract_cve_ids("CVE-202-1234 CVE-2021-abc CVE-2021-123") == []

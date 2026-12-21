"""Tests for CPE 2.3 parsing, normalization, and accurate version range matching."""

from __future__ import annotations

from app.core.schemas import AffectedProductRange, NormalizedCVE, SoftwareInventoryItem
from app.core.version_matcher import (
    build_cpe23,
    compare_versions,
    evaluate_cve_against_software,
    normalize_vendor_product,
    parse_cpe23,
    parse_version,
)


def test_parse_cpe23_and_escaping() -> None:
    cpe = "cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*"
    parsed = parse_cpe23(cpe)
    assert parsed is not None
    assert parsed.part == "a"
    assert parsed.vendor == "apache"
    assert parsed.product == "http_server"
    assert parsed.version == "2.4.57"


def test_normalize_aliases() -> None:
    assert normalize_vendor_product("", "Apache HTTP Server") == ("apache", "http_server")
    assert normalize_vendor_product("", "openssh-server") == ("openbsd", "openssh")
    assert normalize_vendor_product("", "log4j") == ("apache", "log4j")
    assert build_cpe23("", "log4j", "2.14.1") == "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"


def test_version_comparisons() -> None:
    assert compare_versions("2.14.1", "2.15.0") == -1
    assert compare_versions("2.15.0", "2.15.0") == 0
    assert compare_versions("2.16.0", "2.15.0") == 1
    assert compare_versions("2.4", "2.4.0") == 0
    # OpenSSH portable patch releases
    assert compare_versions("8.9p1", "9.8p1") == -1
    assert compare_versions("9.8p1", "9.8p1") == 0
    assert compare_versions("9.9p1", "9.8p1") == 1
    # OpenSSL letter-patch releases
    assert compare_versions("1.1.1k", "1.1.1w") == -1
    assert compare_versions("1.1.1w", "1.1.1w") == 0
    assert compare_versions("1.1.1k", "1.1.1j") == 1
    # Pre-releases
    assert compare_versions("2.0rc1", "2.0") == -1
    assert compare_versions("2.0a1", "2.0b1") == -1


def test_distro_packaged_version_flag() -> None:
    pv = parse_version("1:2.4.57-1+deb12u1")
    assert pv is not None
    assert pv.is_distro_packaged is True
    assert pv.release == (2, 4, 57)


def _sample_log4shell_cve() -> NormalizedCVE:
    return NormalizedCVE(
        cve_id="CVE-2021-44228",
        title="Apache Log4j2 JNDI RCE",
        cvss_version="3.1",
        cvss_score=10.0,
        severity="CRITICAL",
        is_kev=True,
        affected_products=[
            AffectedProductRange(
                vendor="apache",
                product="log4j",
                cpe_criteria="cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                version_start_including="2.0",
                version_end_excluding="2.15.0",
            )
        ],
    )


def test_confirmed_affected_in_range() -> None:
    item = SoftwareInventoryItem(vendor="apache", product="log4j", version="2.14.1")
    ev = evaluate_cve_against_software(item, _sample_log4shell_cve())
    assert ev.match_status == "confirmed_affected"
    assert ev.fixed_version == "2.15.0"
    assert ev.is_kev is True


def test_not_affected_at_exclusive_upper_bound() -> None:
    item = SoftwareInventoryItem(vendor="apache", product="log4j", version="2.15.0")
    ev = evaluate_cve_against_software(item, _sample_log4shell_cve())
    assert ev.match_status == "not_affected"


def test_not_affected_below_inclusive_lower_bound() -> None:
    item = SoftwareInventoryItem(vendor="apache", product="log4j", version="1.2.17")
    ev = evaluate_cve_against_software(item, _sample_log4shell_cve())
    assert ev.match_status == "not_affected"


def test_exclusive_start_and_inclusive_end() -> None:
    cve = NormalizedCVE(
        cve_id="CVE-2024-9999",
        severity="HIGH",
        cvss_score=7.5,
        affected_products=[
            AffectedProductRange(
                vendor="example",
                product="widget",
                cpe_criteria="cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*",
                version_start_excluding="1.0.0",
                version_end_including="1.5.0",
            )
        ],
    )
    assert evaluate_cve_against_software(SoftwareInventoryItem(vendor="example", product="widget", version="1.0.0"), cve).match_status == "not_affected"
    assert evaluate_cve_against_software(SoftwareInventoryItem(vendor="example", product="widget", version="1.0.1"), cve).match_status == "confirmed_affected"
    assert evaluate_cve_against_software(SoftwareInventoryItem(vendor="example", product="widget", version="1.5.0"), cve).match_status == "confirmed_affected"
    assert evaluate_cve_against_software(SoftwareInventoryItem(vendor="example", product="widget", version="1.5.1"), cve).match_status == "not_affected"


def test_distro_backport_classified_potentially_affected() -> None:
    cve = NormalizedCVE(
        cve_id="CVE-2024-6387",
        severity="HIGH",
        cvss_score=8.1,
        affected_products=[
            AffectedProductRange(
                vendor="openbsd",
                product="openssh",
                cpe_criteria="cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                version_start_including="8.5p1",
                version_end_excluding="9.8p1",
            )
        ],
    )
    # Debian/Kali backported package string MUST NOT be reported blindly as confirmed_affected
    ev = evaluate_cve_against_software(
        SoftwareInventoryItem(vendor="openbsd", product="openssh", version="1:9.2p1-2+deb12u3"),
        cve,
    )
    assert ev.match_status == "potentially_affected"
    assert "backport" in ev.explanation.lower()


def test_exact_match_and_and_os_context() -> None:
    cve = NormalizedCVE(
        cve_id="CVE-2024-1111",
        severity="HIGH",
        affected_products=[
            AffectedProductRange(
                vendor="openbsd",
                product="openssh",
                cpe_criteria="cpe:2.3:a:openbsd:openssh:9.0p1:*:*:*:*:*:*:*",
                target_version="9.0p1",
                config_group=0,
                config_operator="AND",
                vulnerable=True,
            ),
            AffectedProductRange(
                vendor="linux",
                product="linux_kernel",
                cpe_criteria="cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                part="o",
                config_group=0,
                config_operator="AND",
                vulnerable=False,
            ),
        ],
    )
    # Without OS -> potentially_affected
    assert evaluate_cve_against_software(
        SoftwareInventoryItem(vendor="openbsd", product="openssh", version="9.0p1"), cve
    ).match_status == "potentially_affected"
    # With matching OS -> confirmed_affected
    assert evaluate_cve_against_software(
        SoftwareInventoryItem(vendor="openbsd", product="openssh", version="9.0p1", os_name="linux"), cve
    ).match_status == "confirmed_affected"
    # With non-matching OS -> not_affected
    assert evaluate_cve_against_software(
        SoftwareInventoryItem(vendor="openbsd", product="openssh", version="9.0p1", os_name="windows"), cve
    ).match_status == "not_affected"


def test_no_cpe_metadata_is_insufficient_info() -> None:
    cve = NormalizedCVE(cve_id="CVE-2025-0001", description="Unanalyzed record", affected_products=[])
    ev = evaluate_cve_against_software(
        SoftwareInventoryItem(vendor="foo", product="bar", version="1.0.0"), cve
    )
    assert ev.match_status == "insufficient_information"


def test_multi_range_fixed_version_selects_matching_branch() -> None:
    """Regression test: CVE-2024-6387 has both <4.4 and 8.5p1..9.8p1 ranges; 8.9p1 must report 9.8p1."""
    cve = NormalizedCVE(
        cve_id="CVE-2024-6387",
        severity="HIGH",
        cvss_score=8.1,
        fixed_versions=["4.4", "9.8p1"],
        affected_products=[
            AffectedProductRange(
                vendor="openbsd",
                product="openssh",
                cpe_criteria="cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                version_end_excluding="4.4",
            ),
            AffectedProductRange(
                vendor="openbsd",
                product="openssh",
                cpe_criteria="cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                version_start_including="8.5p1",
                version_end_excluding="9.8p1",
            ),
        ],
    )
    ev = evaluate_cve_against_software(
        SoftwareInventoryItem(vendor="openbsd", product="openssh", version="8.9p1"), cve
    )
    assert ev.match_status == "confirmed_affected"
    assert ev.fixed_version == "9.8p1"


def test_wildcard_cpe_not_blindly_confirmed() -> None:
    cve = NormalizedCVE(
        cve_id="CVE-2025-0002",
        affected_products=[
            AffectedProductRange(
                vendor="foo",
                product="bar",
                cpe_criteria="cpe:2.3:a:foo:bar:*:*:*:*:*:*:*:*",
                target_version="*",
            )
        ],
    )
    ev = evaluate_cve_against_software(
        SoftwareInventoryItem(vendor="foo", product="bar", version="1.0.0"), cve
    )
    assert ev.match_status == "potentially_affected"

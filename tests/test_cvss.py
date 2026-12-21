"""Official FIRST CVSS 3.1, CVSS 4.0, and legacy CVSS 2.0 calculation tests."""

from __future__ import annotations

import pytest

from app.core.cvss_engine import (
    build_cvss31_vector,
    build_cvss40_vector,
    calculate_cvss,
    explain_metric,
    score_to_severity,
    validate_vector,
)


class TestCVSS31:
    def test_log4shell_critical_10(self) -> None:
        res = calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        assert res.version == "3.1"
        assert res.base_score == 10.0
        assert res.severity == "CRITICAL"
        assert res.exploitability_subscore is not None
        assert res.impact_subscore is not None

    def test_zero_impact_score(self) -> None:
        res = calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
        assert res.base_score == 0.0
        assert res.severity == "NONE"

    def test_high_network_dos(self) -> None:
        # Heartbleed-style CVSS 3.1
        res = calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
        assert res.base_score == 7.5
        assert res.severity == "HIGH"

    def test_regresshion_cvss31(self) -> None:
        # CVE-2024-6387 official NVD CVSS 3.1 vector
        res = calculate_cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H")
        assert res.base_score == 8.1
        assert res.severity == "HIGH"

    def test_medium_xss_scope_changed(self) -> None:
        res = calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
        assert res.base_score == 6.1
        assert res.severity == "MEDIUM"

    def test_low_severity_local(self) -> None:
        res = calculate_cvss("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
        assert res.base_score == 1.8
        assert res.severity == "LOW"

    def test_build_cvss31_vector(self) -> None:
        vec = build_cvss31_vector({"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"})
        assert vec == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"


class TestCVSS40:
    def test_cvss40_max_critical(self) -> None:
        vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
        res = calculate_cvss(vec)
        assert res.version == "4.0"
        assert res.base_score == 10.0
        assert res.severity == "CRITICAL"

    def test_cvss40_zero_score(self) -> None:
        vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
        res = calculate_cvss(vec)
        assert res.base_score == 0.0
        assert res.severity == "NONE"

    def test_cvss40_high_official_example(self) -> None:
        # Official FIRST CVSS 4.0 example: AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N -> 9.3 Critical
        vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        res = calculate_cvss(vec)
        assert res.base_score == 9.3
        assert res.severity == "CRITICAL"

    def test_cvss40_with_threat_and_env(self) -> None:
        vec = build_cvss40_vector(
            {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N", "VC": "H", "VI": "H", "VA": "H", "E": "P", "CR": "M"}
        )
        assert vec.startswith("CVSS:4.0/")
        res = calculate_cvss(vec)
        assert res.version == "4.0"
        assert 0.0 <= res.base_score <= 10.0

    def test_cvss40_adjacent_low_medium(self) -> None:
        vec = "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
        res = calculate_cvss(vec)
        assert res.severity in {"NONE", "LOW"}
        assert res.base_score < 4.0


class TestValidationAndHelpers:
    def test_invalid_vector_rejected(self) -> None:
        with pytest.raises(ValueError):
            calculate_cvss("CVSS:3.1/AV:Z/AC:L")
        ok, msg = validate_vector("NOT-A-VECTOR")
        assert not ok
        assert "Invalid" in msg

    def test_empty_vector_rejected(self) -> None:
        with pytest.raises(ValueError):
            calculate_cvss("")

    def test_score_to_severity_boundaries(self) -> None:
        assert score_to_severity(None) == "UNKNOWN"
        assert score_to_severity(0.0) == "NONE"
        assert score_to_severity(3.9) == "LOW"
        assert score_to_severity(4.0) == "MEDIUM"
        assert score_to_severity(6.9) == "MEDIUM"
        assert score_to_severity(7.0) == "HIGH"
        assert score_to_severity(8.9) == "HIGH"
        assert score_to_severity(9.0) == "CRITICAL"

    def test_explain_metric(self) -> None:
        txt = explain_metric("3.1", "AV", "N")
        assert "Attack Vector" in txt and "Network" in txt
        txt4 = explain_metric("4.0", "AT", "P")
        assert "Attack Requirements" in txt4 and "Present" in txt4

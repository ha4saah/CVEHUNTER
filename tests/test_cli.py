"""Tests for CVEHUNTER Typer CLI commands."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from app.cli.commands import app

runner = CliRunner()


def test_cli_version_help_and_cvss(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("CVEHUNTER_HOME", str(tmp_path / "home"))

    v = runner.invoke(app, ["--version"])
    assert v.exit_code == 0
    assert "CVEHUNTER" in v.stdout

    h = runner.invoke(app, ["--help"])
    assert h.exit_code == 0
    assert "scan" in h.stdout and "search" in h.stdout and "report" in h.stdout

    c = runner.invoke(app, ["cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"])
    assert c.exit_code == 0
    assert "10.0" in c.stdout and "CRITICAL" in c.stdout

    bad = runner.invoke(app, ["cvss", "INVALID"])
    assert bad.exit_code != 0

    info = runner.invoke(app, ["db", "info"])
    assert info.exit_code == 0
    assert "cve_records" in info.stdout

    wa = runner.invoke(app, ["watchlist", "add", "product", "openssh"])
    assert wa.exit_code == 0
    wl = runner.invoke(app, ["watchlist", "list"])
    assert wl.exit_code == 0 and "openssh" in wl.stdout

    vh = runner.invoke(app, ["verify-headers", "http://127.0.0.1:8000"])
    assert vh.exit_code == 2  # Blocked without --confirm-authorized

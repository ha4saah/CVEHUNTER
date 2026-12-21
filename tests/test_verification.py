"""Tests for the Safe Verification Lab authorization gates and non-destructive checks."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from app.config import AppConfig
from app.core.engine import CVEHunterEngine
from app.core.verification import (
    AuthorizationRequiredError,
    LabModeRestrictionError,
    audit_configuration_text,
    check_http_security_headers,
    check_service_banner,
    is_lab_target,
    parse_banner_product_version,
)


class _LabHandler(BaseHTTPRequestHandler):
    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.57")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Set-Cookie", "session=abc123")
        self.end_headers()

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.57")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Set-Cookie", "session=abc123")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, format, *args) -> None:
        return


def test_authorization_and_lab_mode_gates() -> None:
    with pytest.raises(AuthorizationRequiredError):
        check_http_security_headers("http://127.0.0.1:8080", confirmed_authorized=False)

    with pytest.raises(LabModeRestrictionError):
        check_http_security_headers("https://example.com", confirmed_authorized=True, safe_lab_mode=True)

    assert is_lab_target("http://localhost:8000") is True
    assert is_lab_target("127.0.0.1") is True
    assert is_lab_target("192.168.10.5") is True
    assert is_lab_target("8.8.8.8") is False


def test_local_http_headers_and_banner_check(tmp_path: Path) -> None:
    server = HTTPServer(("127.0.0.1", 0), _LabHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    cfg = AppConfig(data_dir=tmp_path / "data", config_dir=tmp_path / "cfg")
    eng = CVEHunterEngine(cfg)
    try:
        results = eng.verification.run_http_headers(
            f"http://127.0.0.1:{port}", confirmed_authorized=True, safe_lab_mode=True
        )
        by_type = {r["check_type"]: r for r in results}
        assert by_type["http_header:x-content-type-options"]["result"] == "not_vulnerable"
        assert by_type["http_header:content-security-policy"]["result"] == "potentially_vulnerable"
        assert by_type["banner_disclosure:server"]["result"] == "potentially_vulnerable"
        assert by_type["http_cookie_flags"]["result"] == "potentially_vulnerable"

        # Persisted in SQLite
        stored = eng.verification.list_results()
        assert len(stored) == len(results)

        banner = check_service_banner(
            "127.0.0.1", port, confirmed_authorized=True, safe_lab_mode=True, http_probe=True
        )
        assert "Apache/2.4.57" in banner.actual_observation
    finally:
        eng.close()
        server.shutdown()
        server.server_close()


def test_banner_parser_and_config_audit() -> None:
    assert parse_banner_product_version("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3") == ("openbsd", "openssh", "8.9p1")
    assert parse_banner_product_version("nginx/1.24.0") == ("f5", "nginx", "1.24.0")

    cfg_text = """
    # Commented PermitRootLogin yes
    PermitRootLogin yes
    ServerTokens Full
    DEBUG = True
    """
    findings = audit_configuration_text("lab.conf", cfg_text)
    rules = {f.check_type for f in findings}
    assert "config_audit:ssh_permit_root_login" in rules
    assert "config_audit:apache_server_tokens" in rules
    assert "config_audit:app_debug_mode" in rules

"""Safe, non-destructive vulnerability verification engine.

Strict defensive constraints:
- Explicit target authorization confirmation is REQUIRED before any active network check.
- Safe Lab Mode restricts targets to localhost and RFC1918 private lab addresses.
- Performs ONLY read-only defensive checks: HTTP security headers, TLS configuration,
  service banner collection, software version fingerprinting, and local config auditing.
- NO autonomous exploitation, NO RCE, NO payloads, NO credential testing, NO persistence.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
from cryptography import x509

from app.core.schemas import VerificationCheckRecord


class AuthorizationRequiredError(PermissionError):
    """Raised when an active verification check is invoked without explicit confirmation."""


class LabModeRestrictionError(ValueError):
    """Raised when Safe Lab Mode blocks a non-local target."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def extract_host(target: str) -> str:
    raw = (target or "").strip()
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or "").strip().lower()
    if raw.startswith("[") and "]" in raw:
        return raw[1 : raw.index("]")].lower()
    if raw.count(":") == 1:
        return raw.split(":", 1)[0].strip().lower()
    return raw.lower()


def is_lab_target(target: str) -> bool:
    """Return True if target resolves/parses as localhost or RFC1918 private lab IP."""
    host = extract_host(target)
    if not host:
        return False
    if host in {"localhost", "localhost.localdomain", "127.0.0.1", "::1"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return bool(ip.is_loopback or ip.is_private)
    except ValueError:
        return False


def enforce_authorization(
    target: str, confirmed_authorized: bool, safe_lab_mode: bool = True
) -> None:
    if not confirmed_authorized:
        raise AuthorizationRequiredError(
            "Explicit authorization confirmation is required before performing active checks "
            f"against '{target}'."
        )
    if safe_lab_mode and not is_lab_target(target):
        raise LabModeRestrictionError(
            f"Safe Lab Mode is enabled: target '{target}' is not a localhost or private RFC1918 address. "
            "Disable Safe Lab Mode only when assessing explicitly authorized external targets."
        )


def _normalize_http_url(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        raise ValueError("Target URL cannot be empty.")
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid HTTP(S) URL: {url}")
    return raw


def check_http_security_headers(
    url: str,
    confirmed_authorized: bool = False,
    safe_lab_mode: bool = True,
    timeout: float = 10.0,
) -> list[VerificationCheckRecord]:
    """Perform a non-destructive HTTP GET and evaluate defensive security headers."""
    enforce_authorization(url, confirmed_authorized, safe_lab_mode)
    target_url = _normalize_http_url(url)
    ts = _now()
    results: list[VerificationCheckRecord] = []

    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            verify=False,  # TLS certificate validation is audited separately in check_tls_configuration.
            headers={"User-Agent": "CVEHUNTER-DefensiveHeaderAudit/1.0"},
        ) as client:
            resp = client.get(target_url)
    except httpx.HTTPError as exc:
        return [
            VerificationCheckRecord(
                target=target_url,
                check_type="http_security_headers",
                timestamp=ts,
                expected_condition="Reachable HTTP(S) endpoint returning response headers",
                actual_observation=f"Connection error: {exc}",
                result="inconclusive",
                confidence="low",
                evidence={"error": str(exc)},
                authorized_confirmed=confirmed_authorized,
            )
        ]

    headers = {k.lower(): v for k, v in resp.headers.items()}
    is_https = str(resp.url).startswith("https://")

    required_headers: list[tuple[str, str, bool]] = [
        ("strict-transport-security", "HSTS header enforces HTTPS transport", is_https),
        ("content-security-policy", "CSP restricts script/resource origins to mitigate XSS", True),
        ("x-content-type-options", "Value 'nosniff' prevents MIME-type sniffing", True),
        ("x-frame-options", "DENY or SAMEORIGIN mitigates clickjacking (or CSP frame-ancestors)", True),
        ("referrer-policy", "Controls referrer leakage to third-party origins", True),
        ("permissions-policy", "Restricts browser APIs (camera, geolocation, etc.)", False),
    ]

    for hdr, rationale, critical_flag in required_headers:
        val = headers.get(hdr)
        if hdr == "strict-transport-security" and not is_https:
            results.append(
                VerificationCheckRecord(
                    target=target_url,
                    check_type=f"http_header:{hdr}",
                    timestamp=ts,
                    expected_condition="HTTPS endpoint with Strict-Transport-Security header",
                    actual_observation="Endpoint served over plaintext HTTP without HSTS",
                    result="potentially_vulnerable",
                    confidence="high",
                    evidence={"scheme": "http", "status_code": resp.status_code},
                    authorized_confirmed=confirmed_authorized,
                    notes=rationale,
                )
            )
            continue

        if val:
            if hdr == "x-content-type-options" and val.strip().lower() != "nosniff":
                outcome = "potentially_vulnerable"
            else:
                outcome = "not_vulnerable"
            results.append(
                VerificationCheckRecord(
                    target=target_url,
                    check_type=f"http_header:{hdr}",
                    timestamp=ts,
                    expected_condition=rationale,
                    actual_observation=f"Header present: {hdr}: {val}",
                    result=outcome,  # type: ignore[arg-type]
                    confidence="high",
                    evidence={"header": hdr, "value": val, "status_code": resp.status_code},
                    authorized_confirmed=confirmed_authorized,
                )
            )
        else:
            results.append(
                VerificationCheckRecord(
                    target=target_url,
                    check_type=f"http_header:{hdr}",
                    timestamp=ts,
                    expected_condition=rationale,
                    actual_observation=f"Header '{hdr}' is missing from HTTP {resp.status_code} response",
                    result="potentially_vulnerable" if critical_flag else "inconclusive",
                    confidence="high" if critical_flag else "medium",
                    evidence={"header": hdr, "value": None, "status_code": resp.status_code},
                    authorized_confirmed=confirmed_authorized,
                    notes=rationale,
                )
            )

    # Check server / version disclosure headers.
    for disc in ("server", "x-powered-by"):
        val = headers.get(disc)
        if not val:
            continue
        has_ver = bool(re.search(r"\d+\.\d+", val))
        results.append(
            VerificationCheckRecord(
                target=target_url,
                check_type=f"banner_disclosure:{disc}",
                timestamp=ts,
                expected_condition=f"Suppress detailed version disclosure in '{disc}' header",
                actual_observation=f"{disc}: {val}",
                result="potentially_vulnerable" if has_ver else "not_vulnerable",
                confidence="high",
                evidence={"header": disc, "value": val, "contains_version": has_ver},
                authorized_confirmed=confirmed_authorized,
                notes="Extracted version may be cross-checked against CVE database.",
            )
        )

    # Check Set-Cookie security flags.
    set_cookies = resp.headers.get_list("set-cookie")
    if set_cookies:
        insecure_cookies: list[str] = []
        for raw_cookie in set_cookies:
            low = raw_cookie.lower()
            cookie_name = raw_cookie.split("=", 1)[0].strip()
            missing: list[str] = []
            if is_https and "secure" not in low:
                missing.append("Secure")
            if "httponly" not in low:
                missing.append("HttpOnly")
            if "samesite" not in low:
                missing.append("SameSite")
            if missing:
                insecure_cookies.append(f"{cookie_name} (missing {', '.join(missing)})")
        results.append(
            VerificationCheckRecord(
                target=target_url,
                check_type="http_cookie_flags",
                timestamp=ts,
                expected_condition="Session cookies set Secure, HttpOnly, and SameSite attributes",
                actual_observation=(
                    "Missing attributes: " + "; ".join(insecure_cookies)
                    if insecure_cookies
                    else f"All {len(set_cookies)} cookie(s) specify recommended flags"
                ),
                result="potentially_vulnerable" if insecure_cookies else "not_vulnerable",
                confidence="medium",
                evidence={"cookie_count": len(set_cookies), "issues": insecure_cookies},
                authorized_confirmed=confirmed_authorized,
            )
        )

    return results


def check_tls_configuration(
    host: str,
    port: int = 443,
    confirmed_authorized: bool = False,
    safe_lab_mode: bool = True,
    timeout: float = 10.0,
) -> list[VerificationCheckRecord]:
    """Inspect TLS protocol version, cipher suite, and certificate properties (read-only)."""
    clean_host = extract_host(host)
    if not clean_host:
        raise ValueError("Host cannot be empty.")
    if not (1 <= int(port) <= 65535):
        raise ValueError(f"Invalid TCP port: {port}")
    enforce_authorization(clean_host, confirmed_authorized, safe_lab_mode)

    target_label = f"{clean_host}:{port}"
    ts = _now()
    results: list[VerificationCheckRecord] = []

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((clean_host, int(port)), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                tls_version = ssock.version() or "Unknown"
                cipher_name, cipher_proto, cipher_bits = ssock.cipher() or ("Unknown", "Unknown", 0)
                der_cert = ssock.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as exc:
        return [
            VerificationCheckRecord(
                target=target_label,
                check_type="tls_handshake",
                timestamp=ts,
                expected_condition="Successful TLS 1.2+ handshake",
                actual_observation=f"TLS connection failed: {exc}",
                result="inconclusive",
                confidence="low",
                evidence={"error": str(exc)},
                authorized_confirmed=confirmed_authorized,
            )
        ]

    # Protocol version assessment.
    deprecated = tls_version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
    results.append(
        VerificationCheckRecord(
            target=target_label,
            check_type="tls_protocol_version",
            timestamp=ts,
            expected_condition="Negotiate TLSv1.2 or TLSv1.3",
            actual_observation=f"Negotiated {tls_version} ({cipher_name}, {cipher_bits}-bit)",
            result="verified" if deprecated else "not_vulnerable",
            confidence="high",
            evidence={
                "tls_version": tls_version,
                "cipher_name": cipher_name,
                "cipher_protocol": cipher_proto,
                "cipher_bits": cipher_bits,
            },
            authorized_confirmed=confirmed_authorized,
        )
    )

    # Weak cipher check.
    weak_cipher = (
        cipher_bits < 128
        or any(tok in cipher_name.upper() for tok in ("RC4", "DES", "NULL", "EXPORT", "MD5"))
    )
    results.append(
        VerificationCheckRecord(
            target=target_label,
            check_type="tls_cipher_strength",
            timestamp=ts,
            expected_condition="Strong cipher >= 128 bits without RC4/DES/NULL/EXPORT/MD5",
            actual_observation=f"Active cipher: {cipher_name} ({cipher_bits} bits)",
            result="verified" if weak_cipher else "not_vulnerable",
            confidence="high",
            evidence={"cipher": cipher_name, "bits": cipher_bits},
            authorized_confirmed=confirmed_authorized,
        )
    )

    # Certificate validity and hostname checks using cryptography.x509.
    if der_cert:
        cert = x509.load_der_x509_certificate(der_cert)
        not_after = cert.not_valid_after_utc
        not_before = cert.not_valid_before_utc
        days_remaining = (not_after - ts).days
        is_self_signed = cert.issuer == cert.subject

        sans: list[str] = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = [str(v) for v in ext.value.get_values_for_type(x509.DNSName)]
            sans.extend([str(v) for v in ext.value.get_values_for_type(x509.IPAddress)])
        except x509.ExtensionNotFound:
            pass

        cn = ""
        for attr in cert.subject:
            if attr.oid == x509.NameOID.COMMON_NAME:
                cn = str(attr.value)
                break

        expired = days_remaining < 0
        expiring_soon = 0 <= days_remaining < 30
        if expired:
            cert_outcome = "verified"
            cert_obs = f"Certificate expired {abs(days_remaining)} day(s) ago ({not_after.date()})"
        elif expiring_soon:
            cert_outcome = "potentially_vulnerable"
            cert_obs = f"Certificate expires soon in {days_remaining} day(s) ({not_after.date()})"
        elif is_self_signed:
            cert_outcome = "potentially_vulnerable"
            cert_obs = f"Self-signed certificate valid until {not_after.date()} ({days_remaining} days left)"
        else:
            cert_outcome = "not_vulnerable"
            cert_obs = f"Certificate valid ({not_before.date()} to {not_after.date()}, {days_remaining} days left)"

        results.append(
            VerificationCheckRecord(
                target=target_label,
                check_type="tls_certificate",
                timestamp=ts,
                expected_condition="Valid CA-signed certificate with >= 30 days remaining",
                actual_observation=cert_obs,
                result=cert_outcome,  # type: ignore[arg-type]
                confidence="high",
                evidence={
                    "common_name": cn,
                    "subject_alt_names": sans[:10],
                    "issuer": cert.issuer.rfc4514_string(),
                    "not_before": not_before.isoformat(),
                    "not_after": not_after.isoformat(),
                    "days_remaining": days_remaining,
                    "self_signed": is_self_signed,
                    "signature_algorithm": cert.signature_algorithm_oid._name,
                },
                authorized_confirmed=confirmed_authorized,
            )
        )

    return results


def parse_banner_product_version(banner: str) -> tuple[str, str, str] | None:
    """Heuristically extract (vendor, product, version) from common passive banners."""
    text = (banner or "").strip()
    patterns = [
        (r"SSH-[\d.]+-OpenSSH_([\d.]+(?:p\d+)?)", "openbsd", "openssh"),
        (r"Apache/([\d.]+)", "apache", "http_server"),
        (r"nginx/([\d.]+)", "f5", "nginx"),
        (r"PHP/([\d.]+)", "php", "php"),
        (r"OpenSSL/([\d.]+[a-z]?)", "openssl", "openssl"),
        (r"vsftpd\s+([\d.]+)", "vsftpd_project", "vsftpd"),
        (r"ProFTPD\s+([\d.]+[a-z]?)", "proftpd", "proftpd"),
        (r"Postfix", "postfix", "postfix"),
        (r"Exim\s+([\d.]+)", "exim", "exim"),
    ]
    for pat, vendor, product in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            ver = m.group(1) if m.lastindex else ""
            return vendor, product, ver
    return None


def check_service_banner(
    host: str,
    port: int,
    confirmed_authorized: bool = False,
    safe_lab_mode: bool = True,
    timeout: float = 5.0,
    http_probe: bool = False,
) -> VerificationCheckRecord:
    """Passively read a TCP service greeting banner without sending exploit payloads."""
    clean_host = extract_host(host)
    if not clean_host:
        raise ValueError("Host cannot be empty.")
    port_num = int(port)
    if not (1 <= port_num <= 65535):
        raise ValueError(f"Invalid TCP port: {port}")
    enforce_authorization(clean_host, confirmed_authorized, safe_lab_mode)

    target_label = f"{clean_host}:{port_num}"
    ts = _now()

    try:
        with socket.create_connection((clean_host, port_num), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # For HTTP ports (or explicit http_probe), send a standards-compliant HEAD request.
            if http_probe or port_num in {80, 8080, 8000, 8008, 8888}:
                sock.sendall(f"HEAD / HTTP/1.1\r\nHost: {clean_host}\r\nConnection: close\r\n\r\n".encode("ascii"))
            raw = sock.recv(1024)
    except OSError as exc:
        return VerificationCheckRecord(
            target=target_label,
            check_type="service_banner",
            timestamp=ts,
            expected_condition="Readable banner or minimal version disclosure",
            actual_observation=f"Could not connect / read banner: {exc}",
            result="inconclusive",
            confidence="low",
            evidence={"error": str(exc)},
            authorized_confirmed=confirmed_authorized,
        )

    banner = raw.decode("utf-8", errors="replace").strip().replace("\r", " ").replace("\n", " | ")[:500]
    if not banner:
        return VerificationCheckRecord(
            target=target_label,
            check_type="service_banner",
            timestamp=ts,
            expected_condition="Minimal version disclosure in service greeting",
            actual_observation="Port accepted connection but returned no passive banner",
            result="not_vulnerable",
            confidence="medium",
            evidence={"banner": ""},
            authorized_confirmed=confirmed_authorized,
        )

    fp = parse_banner_product_version(banner)
    evidence: dict[str, Any] = {"banner": banner}
    if fp:
        evidence["fingerprint"] = {"vendor": fp[0], "product": fp[1], "version": fp[2]}

    return VerificationCheckRecord(
        target=target_label,
        check_type="service_banner",
        timestamp=ts,
        expected_condition="Minimize unnecessary software version disclosure in banners",
        actual_observation=f"Collected banner: {banner[:180]}",
        result="potentially_vulnerable" if (fp and fp[2]) else "inconclusive",
        confidence="high" if fp else "medium",
        evidence=evidence,
        authorized_confirmed=confirmed_authorized,
        notes=(
            f"Fingerprinted {fp[0]}:{fp[1]} {fp[2]} — assess in Software Assessment module."
            if fp
            else "No known version fingerprint extracted."
        ),
    )


_CONFIG_AUDIT_RULES: list[tuple[str, str, str, str]] = [
    (
        r"^\s*PermitRootLogin\s+yes\b",
        "ssh_permit_root_login",
        "PermitRootLogin should be 'no' or 'prohibit-password'",
        "SSH daemon allows direct password/interactive root login",
    ),
    (
        r"^\s*PasswordAuthentication\s+yes\b",
        "ssh_password_auth",
        "Prefer key-based SSH authentication (PasswordAuthentication no)",
        "SSH password authentication is explicitly enabled",
    ),
    (
        r"^\s*ServerTokens\s+Full\b",
        "apache_server_tokens",
        "Set 'ServerTokens Prod' to limit version disclosure",
        "Apache ServerTokens Full exposes full OS and module versions",
    ),
    (
        r"^\s*ServerSignature\s+On\b",
        "apache_server_signature",
        "Set 'ServerSignature Off' on error pages",
        "Apache ServerSignature is enabled",
    ),
    (
        r"^\s*DEBUG\s*=\s*True\b",
        "app_debug_mode",
        "Disable DEBUG mode in production deployments",
        "Application debug flag DEBUG=True detected",
    ),
    (
        r"\b(TLSv1(\.0)?|TLSv1\.1|SSLv3)\b",
        "deprecated_tls_directive",
        "Allow only TLSv1.2 and TLSv1.3",
        "Deprecated SSL/TLS protocol version referenced in configuration",
    ),
]


def audit_configuration_text(
    target_name: str, config_text: str, confirmed_authorized: bool = True
) -> list[VerificationCheckRecord]:
    """Perform safe static auditing of user-supplied configuration text."""
    ts = _now()
    findings: list[VerificationCheckRecord] = []
    lines = (config_text or "").splitlines()
    for pat, rule_id, expected, desc in _CONFIG_AUDIT_RULES:
        regex = re.compile(pat, re.IGNORECASE)
        hits: list[dict[str, Any]] = []
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith(";"):
                continue
            if regex.search(line):
                hits.append({"line": idx, "text": stripped[:160]})
        if hits:
            findings.append(
                VerificationCheckRecord(
                    target=target_name or "local-config",
                    check_type=f"config_audit:{rule_id}",
                    timestamp=ts,
                    expected_condition=expected,
                    actual_observation=f"{desc} ({len(hits)} match(es), first at line {hits[0]['line']})",
                    result="verified",
                    confidence="high",
                    evidence={"rule": rule_id, "matches": hits[:10]},
                    authorized_confirmed=confirmed_authorized,
                )
            )
    if not findings:
        findings.append(
            VerificationCheckRecord(
                target=target_name or "local-config",
                check_type="config_audit:baseline",
                timestamp=ts,
                expected_condition="No risky baseline directives detected",
                actual_observation=f"Audited {len(lines)} configuration line(s); none of {len(_CONFIG_AUDIT_RULES)} rules triggered",
                result="not_vulnerable",
                confidence="medium",
                evidence={"lines_checked": len(lines), "rules_checked": len(_CONFIG_AUDIT_RULES)},
                authorized_confirmed=confirmed_authorized,
            )
        )
    return findings

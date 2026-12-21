"""CPE 2.3 normalization and accurate software version range matching engine.

Supports:
- Standard SemVer / PEP 440 versions (e.g. 2.14.1, 1.24.0, 3.0.12)
- OpenSSH portable releases (e.g. 8.9p1, 9.3p2, 9.8p1)
- OpenSSL letter-patch releases (e.g. 1.0.2u, 1.1.1k, 1.1.1w)
- Distro package epochs/revisions (e.g. 1:2.4.57-1+deb12u1) with explicit backport uncertainty flagging
- Pre-release tags (alpha, beta, rc, pre, dev)
- Inclusive and exclusive boundaries (versionStartIncluding/Excluding, versionEndIncluding/Excluding)
- Exact version matching and wildcard matching
- Multi-group NVD configuration nodes (OR/AND + running-on OS context)

Distinguishes strictly between:
- confirmed_affected
- potentially_affected
- not_affected
- insufficient_information
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.core.schemas import (
    AffectedProductRange,
    MatchStatus,
    NormalizedCVE,
    SoftwareInventoryItem,
    VersionMatchEvaluation,
)

# Verified canonical CPE (vendor, product) aliases for common software products.
PRODUCT_ALIASES: dict[str, tuple[str, str]] = {
    "apache httpd": ("apache", "http_server"),
    "apache http server": ("apache", "http_server"),
    "httpd": ("apache", "http_server"),
    "apache2": ("apache", "http_server"),
    "apache log4j": ("apache", "log4j"),
    "log4j": ("apache", "log4j"),
    "log4j2": ("apache", "log4j"),
    "apache tomcat": ("apache", "tomcat"),
    "tomcat": ("apache", "tomcat"),
    "nginx": ("f5", "nginx"),
    "openssh": ("openbsd", "openssh"),
    "openssh-server": ("openbsd", "openssh"),
    "sshd": ("openbsd", "openssh"),
    "openssl": ("openssl", "openssl"),
    "curl": ("haxx", "curl"),
    "libcurl": ("haxx", "curl"),
    "sudo": ("sudo_project", "sudo"),
    "php": ("php", "php"),
    "python": ("python", "python"),
    "python3": ("python", "python"),
    "postgresql": ("postgresql", "postgresql"),
    "postgres": ("postgresql", "postgresql"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "redis": ("redis", "redis"),
    "docker": ("docker", "docker"),
    "wordpress": ("wordpress", "wordpress"),
    "jquery": ("jquery", "jquery"),
    "node": ("nodejs", "node.js"),
    "node.js": ("nodejs", "node.js"),
    "nodejs": ("nodejs", "node.js"),
    "git": ("git-scm", "git"),
    "bind9": ("isc", "bind"),
    "bind": ("isc", "bind"),
    "proftpd": ("proftpd", "proftpd"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "samba": ("samba", "samba"),
    "exim": ("exim", "exim"),
    "postfix": ("postfix", "postfix"),
    "django": ("djangoproject", "django"),
    "flask": ("palletsprojects", "flask"),
    "spring framework": ("vmware", "spring_framework"),
    "grafana": ("grafana", "grafana"),
    "jenkins": ("jenkins", "jenkins"),
    "gitlab": ("gitlab", "gitlab"),
    "xz": ("tukaani", "xz"),
    "xz-utils": ("tukaani", "xz"),
}

# Equivalent vendor names seen historically in NVD CPE entries.
VENDOR_EQUIVALENTS: dict[str, set[str]] = {
    "nginx": {"nginx", "f5"},
    "f5": {"f5", "nginx"},
    "apache": {"apache", "apache_software_foundation"},
    "vmware": {"vmware", "pivotal_software", "springsource", "broadcom"},
    "nodejs": {"nodejs", "node.js"},
    "openbsd": {"openbsd"},
    "debian": {"debian"},
    "canonical": {"canonical", "ubuntu"},
    "redis": {"redis", "redislabs"},
    "oracle": {"oracle", "sun"},
}

_DISTRO_SUFFIX_RE = re.compile(
    r"[-+~](?:deb\d+u\d+|ubuntu[\d.]+|kali\d+|el\d+|fc\d+|amzn\d+|r\d+).*$",
    re.IGNORECASE,
)
_EPOCH_RE = re.compile(r"^\d+:(.+)$")
_CPE_SPLIT_RE = re.compile(r"(?<!\\):")

_PRE_RANK = {
    "dev": -4,
    "a": -3,
    "alpha": -3,
    "b": -2,
    "beta": -2,
    "pre": -1,
    "preview": -1,
    "rc": -1,
    "": 0,
    "p": 1,  # OpenSSH portable patch suffix (e.g., 8.9p1 > 8.9)
    "pl": 1,
    "patch": 1,
}


@dataclass
class ParsedCPE:
    part: str = "a"
    vendor: str = "*"
    product: str = "*"
    version: str = "*"
    update: str = "*"
    edition: str = "*"
    language: str = "*"
    sw_edition: str = "*"
    target_sw: str = "*"
    target_hw: str = "*"
    other: str = "*"
    raw: str = ""


def _unescape_cpe_component(val: str) -> str:
    return re.sub(r"\\(.)", r"\1", val).strip().lower()


def _escape_cpe_component(val: str) -> str:
    cleaned = val.strip().lower().replace(" ", "_")
    if not cleaned:
        return "*"
    return re.sub(r"[^a-z0-9._\-*]", "_", cleaned)


def parse_cpe23(cpe_uri: str) -> ParsedCPE | None:
    """Parse a CPE 2.3 formatted string (or legacy 2.2) into structured components."""
    raw = (cpe_uri or "").strip()
    if not raw:
        return None
    if raw.startswith("cpe:2.3:"):
        parts = _CPE_SPLIT_RE.split(raw)
        if len(parts) < 5:
            return None
        padded = parts + ["*"] * max(0, 13 - len(parts))
        return ParsedCPE(
            part=_unescape_cpe_component(padded[2]),
            vendor=_unescape_cpe_component(padded[3]),
            product=_unescape_cpe_component(padded[4]),
            version=_unescape_cpe_component(padded[5]),
            update=_unescape_cpe_component(padded[6]),
            edition=_unescape_cpe_component(padded[7]),
            language=_unescape_cpe_component(padded[8]),
            sw_edition=_unescape_cpe_component(padded[9]),
            target_sw=_unescape_cpe_component(padded[10]),
            target_hw=_unescape_cpe_component(padded[11]),
            other=_unescape_cpe_component(padded[12]),
            raw=raw,
        )
    if raw.startswith("cpe:/"):
        body = raw[5:]
        parts = body.split(":")
        padded = parts + ["*"] * max(0, 4 - len(parts))
        return ParsedCPE(
            part=padded[0].lower() or "a",
            vendor=_unescape_cpe_component(padded[1]),
            product=_unescape_cpe_component(padded[2]),
            version=_unescape_cpe_component(padded[3]),
            raw=raw,
        )
    return None


def build_cpe23(vendor: str, product: str, version: str = "*", part: str = "a") -> str:
    """Build a normalized CPE 2.3 URI string."""
    v, p = normalize_vendor_product(vendor, product)
    ver = _escape_cpe_component(version) if version and version != "*" else "*"
    return f"cpe:2.3:{part}:{_escape_cpe_component(v)}:{_escape_cpe_component(p)}:{ver}:*:*:*:*:*:*:*"


def normalize_token(value: str) -> str:
    """Normalize software/vendor identifiers for comparison."""
    s = (value or "").strip().lower()
    s = re.sub(r"[\s\-]+", "_", s)
    s = re.sub(r"[^a-z0-9._]", "", s)
    return s.strip("_")


def normalize_vendor_product(vendor: str, product: str) -> tuple[str, str]:
    """Resolve known product aliases into canonical (vendor, product) pairs."""
    v_clean = normalize_token(vendor)
    p_raw = (product or "").strip().lower()
    combined = f"{vendor} {product}".strip().lower()

    if combined in PRODUCT_ALIASES:
        av, ap = PRODUCT_ALIASES[combined]
        return (v_clean or av, ap)
    if p_raw in PRODUCT_ALIASES:
        av, ap = PRODUCT_ALIASES[p_raw]
        return (v_clean or av, ap)

    p_norm = normalize_token(product)
    if p_norm in PRODUCT_ALIASES:
        av, ap = PRODUCT_ALIASES[p_norm]
        return (v_clean or av, ap)
    return (v_clean, p_norm)


def build_virtual_match_string(item: SoftwareInventoryItem) -> str:
    """Build a NVD virtualMatchString CPE prefix for querying."""
    if item.cpe:
        parsed = parse_cpe23(item.cpe)
        if parsed and parsed.vendor != "*" and parsed.product != "*":
            return f"cpe:2.3:{parsed.part}:{parsed.vendor}:{parsed.product}"
    v, p = normalize_vendor_product(item.vendor, item.product)
    if v and p:
        return f"cpe:2.3:a:{v}:{p}"
    return ""


@dataclass
class ParsedVersion:
    raw: str
    upstream: str
    release: tuple[int, ...]
    patch_letter: str = ""
    pre_tag: str = ""
    pre_num: int = 0
    post_p: int = 0
    is_distro_packaged: bool = False
    distro_suffix: str = ""
    valid: bool = True


_VER_MAIN_RE = re.compile(
    r"^v?(?P<nums>\d+(?:\.\d+)*)"
    r"(?:(?P<letter>[a-z])(?=$|[\-_.]))?"
    r"(?:[\-_.]?(?P<tag>alpha|beta|rc|pre|preview|dev|p|pl|patch|a|b)(?P<tnum>\d+)?)?"
    r"(?:[\-_.]?(?:rev|r)?(?P<extra>\d+))?$",
    re.IGNORECASE,
)


def parse_version(version_str: str) -> ParsedVersion | None:
    """Parse software version strings across SemVer, OpenSSH, OpenSSL, and distro formats."""
    raw = (version_str or "").strip()
    if not raw or raw in {"*", "-", "unknown", "n/a"}:
        return None

    work = raw
    is_distro = False
    distro_suffix = ""

    # Strip Debian/RPM epoch prefix (e.g., "1:2.4.57-1+deb12u1").
    epoch_match = _EPOCH_RE.match(work)
    if epoch_match:
        work = epoch_match.group(1)
        is_distro = True

    # Detect distro-specific backport revision suffixes.
    dm = _DISTRO_SUFFIX_RE.search(work)
    if dm:
        is_distro = True
        distro_suffix = dm.group(0)
        work = work[: dm.start()]

    # Also catch generic Debian revision "-1", "-2ubuntu3" without +deb.
    if re.search(r"-\d+$", work) and "." in work:
        # Preserve only if main version precedes the revision.
        base_part, rev_part = work.rsplit("-", 1)
        if re.match(r"^v?\d+(?:\.\d+)*[a-z]?$", base_part, re.IGNORECASE) and rev_part.isdigit():
            is_distro = True
            distro_suffix = f"-{rev_part}{distro_suffix}"
            work = base_part

    m = _VER_MAIN_RE.match(work.strip())
    if not m:
        # Fallback: extract leading numeric dotted component if clearly formatted.
        lead = re.match(r"^v?(\d+(?:\.\d+)+)", work)
        if not lead:
            return None
        nums = tuple(int(x) for x in lead.group(1).split("."))
        return ParsedVersion(
            raw=raw,
            upstream=lead.group(1),
            release=nums,
            is_distro_packaged=True,
            distro_suffix=work[lead.end() :],
            valid=False,  # Heuristic parse
        )

    nums = tuple(int(x) for x in m.group("nums").split("."))
    letter = (m.group("letter") or "").lower()
    tag = (m.group("tag") or "").lower()
    tnum = int(m.group("tnum") or 0)

    # Disambiguate OpenSSL single trailing letter ('1.1.1k') vs 'a'/'b' pre-release tag.
    pre_tag = ""
    pre_num = 0
    post_p = 0
    patch_letter = ""

    if letter:
        patch_letter = letter
    if tag in {"p", "pl", "patch"}:
        post_p = tnum
    elif tag in {"a", "alpha", "b", "beta", "rc", "pre", "preview", "dev"}:
        pre_tag = tag
        pre_num = tnum

    return ParsedVersion(
        raw=raw,
        upstream=work.strip(),
        release=nums,
        patch_letter=patch_letter,
        pre_tag=pre_tag,
        pre_num=pre_num,
        post_p=post_p,
        is_distro_packaged=is_distro,
        distro_suffix=distro_suffix,
        valid=True,
    )


def compare_versions(a_str: str, b_str: str) -> int | None:
    """Compare two version strings.

    Returns -1 if a < b, 0 if a == b, +1 if a > b, or None if incomparable.
    """
    a = parse_version(a_str)
    b = parse_version(b_str)
    if a is None or b is None:
        return None

    # Normalize release tuple lengths with trailing zeros for comparison (e.g. 2.4 == 2.4.0).
    max_len = max(len(a.release), len(b.release))
    ra = a.release + (0,) * (max_len - len(a.release))
    rb = b.release + (0,) * (max_len - len(b.release))
    if ra != rb:
        return -1 if ra < rb else 1

    # Compare OpenSSL-style letter patch (e.g., '' < 'a' < 'b' < ... < 'k' < 'w').
    # Only treat single letter as patch increment when neither uses a pre-release tag.
    if not a.pre_tag and not b.pre_tag and (a.patch_letter != b.patch_letter):
        if not a.patch_letter:
            return -1
        if not b.patch_letter:
            return 1
        return -1 if a.patch_letter < b.patch_letter else 1

    # Compare pre-release vs final vs post-patch (e.g., 2.0rc1 < 2.0 < 2.0p1).
    rank_a = 1 if a.post_p > 0 else _PRE_RANK.get(a.pre_tag, 0)
    rank_b = 1 if b.post_p > 0 else _PRE_RANK.get(b.pre_tag, 0)
    if rank_a != rank_b:
        return -1 if rank_a < rank_b else 1

    if rank_a < 0:
        if a.pre_num != b.pre_num:
            return -1 if a.pre_num < b.pre_num else 1
    elif rank_a > 0:
        if a.post_p != b.post_p:
            return -1 if a.post_p < b.post_p else 1

    return 0


def _vendors_match(query_vendor: str, cpe_vendor: str) -> bool:
    if not query_vendor or query_vendor == "*":
        return True
    qv = normalize_token(query_vendor)
    cv = normalize_token(cpe_vendor)
    if qv == cv:
        return True
    return cv in VENDOR_EQUIVALENTS.get(qv, set()) or qv in VENDOR_EQUIVALENTS.get(cv, set())


def _products_match(query_product: str, cpe_product: str) -> bool:
    qp = normalize_token(query_product)
    cp = normalize_token(cpe_product)
    if not qp or not cp:
        return False
    if qp == cp:
        return True
    # Check normalized aliases.
    _, q_canon = normalize_vendor_product("", qp)
    _, c_canon = normalize_vendor_product("", cp)
    return q_canon == c_canon


def _check_single_range(
    installed_ver: str, rng: AffectedProductRange
) -> tuple[str, str]:
    """Evaluate installed_ver against a single AffectedProductRange.

    Returns (outcome, detail) where outcome is one of:
      'match', 'no_match', 'insufficient'
    """
    has_bounds = any(
        [
            rng.version_start_including,
            rng.version_start_excluding,
            rng.version_end_including,
            rng.version_end_excluding,
        ]
    )

    if has_bounds:
        reasons: list[str] = []
        if rng.version_start_including:
            cmp = compare_versions(installed_ver, rng.version_start_including)
            if cmp is None:
                return "insufficient", f"Could not compare {installed_ver} with >= {rng.version_start_including}"
            if cmp < 0:
                return "no_match", f"{installed_ver} < {rng.version_start_including} (below vulnerable start)"
            reasons.append(f">= {rng.version_start_including}")

        if rng.version_start_excluding:
            cmp = compare_versions(installed_ver, rng.version_start_excluding)
            if cmp is None:
                return "insufficient", f"Could not compare {installed_ver} with > {rng.version_start_excluding}"
            if cmp <= 0:
                return "no_match", f"{installed_ver} <= {rng.version_start_excluding} (not after exclusive start)"
            reasons.append(f"> {rng.version_start_excluding}")

        if rng.version_end_including:
            cmp = compare_versions(installed_ver, rng.version_end_including)
            if cmp is None:
                return "insufficient", f"Could not compare {installed_ver} with <= {rng.version_end_including}"
            if cmp > 0:
                return "no_match", f"{installed_ver} > {rng.version_end_including} (above vulnerable end)"
            reasons.append(f"<= {rng.version_end_including}")

        if rng.version_end_excluding:
            cmp = compare_versions(installed_ver, rng.version_end_excluding)
            if cmp is None:
                return "insufficient", f"Could not compare {installed_ver} with < {rng.version_end_excluding}"
            if cmp >= 0:
                return "no_match", f"{installed_ver} >= {rng.version_end_excluding} (fixed boundary reached)"
            reasons.append(f"< {rng.version_end_excluding}")

        return "match", f"Installed version {installed_ver} satisfies vulnerable range ({' and '.join(reasons)})"

    target_v = (rng.target_version or "*").strip()
    if target_v in {"*", "-"}:
        # Unbounded CPE version wildcard — product matches, but exact version scope is unspecified.
        return "insufficient", "CPE specifies wildcard version (*) without explicit version range bounds"

    cmp = compare_versions(installed_ver, target_v)
    if cmp is None:
        return "insufficient", f"Could not compare {installed_ver} with exact version {target_v}"
    if cmp == 0:
        return "match", f"Installed version {installed_ver} exactly matches affected version {target_v}"
    return "no_match", f"Installed version {installed_ver} does not match affected version {target_v}"


def evaluate_cve_against_software(
    item: SoftwareInventoryItem, cve: NormalizedCVE
) -> VersionMatchEvaluation:
    """Evaluate a NormalizedCVE against a SoftwareInventoryItem with transparent evidence."""
    query_vendor, query_product = normalize_vendor_product(item.vendor, item.product)
    query_cpe_parsed = parse_cpe23(item.cpe) if item.cpe else None
    if query_cpe_parsed:
        if query_cpe_parsed.vendor not in {"*", "-"}:
            query_vendor = query_cpe_parsed.vendor
        if query_cpe_parsed.product not in {"*", "-"}:
            query_product = query_cpe_parsed.product
        effective_version = (
            item.version.strip()
            if item.version.strip()
            else (query_cpe_parsed.version if query_cpe_parsed.version not in {"*", "-"} else "")
        )
    else:
        effective_version = item.version.strip()

    display_cpe = item.cpe or build_cpe23(query_vendor, query_product, effective_version or "*")
    parsed_installed = parse_version(effective_version) if effective_version else None

    # Find affected product entries matching vendor & product.
    matched_entries: list[AffectedProductRange] = []
    os_context_by_group: dict[int, list[AffectedProductRange]] = {}

    for ap in cve.affected_products:
        if ap.config_operator.upper() == "AND" and ap.part == "o":
            os_context_by_group.setdefault(ap.config_group, []).append(ap)
        if not ap.vulnerable:
            continue
        if _products_match(query_product, ap.product) and _vendors_match(query_vendor, ap.vendor):
            matched_entries.append(ap)

    # No structured CPE entries matched this product.
    if not matched_entries:
        if not cve.affected_products:
            return VersionMatchEvaluation(
                cve_id=cve.cve_id,
                vendor=query_vendor,
                product=query_product,
                installed_version=effective_version,
                cpe_uri=display_cpe,
                match_status="insufficient_information",
                cvss_score=cve.cvss_score,
                cvss_version=cve.cvss_version,
                cvss_vector=cve.cvss_vector,
                severity=cve.severity,
                is_kev=cve.is_kev,
                remediation=cve.remediation,
                explanation=(
                    f"{cve.cve_id} does not include structured CPE or version-range metadata in local/API data. "
                    "Manual review is required before treating this software as affected."
                ),
                evidence={"matched_cpes": [], "reason": "no_cpe_metadata"},
            )
        return VersionMatchEvaluation(
            cve_id=cve.cve_id,
            vendor=query_vendor,
            product=query_product,
            installed_version=effective_version,
            cpe_uri=display_cpe,
            match_status="not_affected",
            cvss_score=cve.cvss_score,
            cvss_version=cve.cvss_version,
            cvss_vector=cve.cvss_vector,
            severity=cve.severity,
            is_kev=cve.is_kev,
            remediation=cve.remediation,
            explanation=(
                f"Structured CPE records for {cve.cve_id} do not list "
                f"{query_vendor or '*'}:{query_product} as a vulnerable component."
            ),
            evidence={"matched_cpes": [], "total_cve_cpes": len(cve.affected_products)},
        )

    if not effective_version or parsed_installed is None:
        return VersionMatchEvaluation(
            cve_id=cve.cve_id,
            vendor=query_vendor,
            product=query_product,
            installed_version=effective_version or "(unknown)",
            cpe_uri=display_cpe,
            match_status="insufficient_information",
            fixed_version=", ".join(cve.fixed_versions[:5]),
            cvss_score=cve.cvss_score,
            cvss_version=cve.cvss_version,
            cvss_vector=cve.cvss_vector,
            severity=cve.severity,
            is_kev=cve.is_kev,
            remediation=cve.remediation,
            explanation=(
                f"Product {query_vendor}:{query_product} matches {cve.cve_id}, "
                "but the installed version is missing or could not be parsed cleanly."
            ),
            evidence={"matched_cpes": [m.cpe_criteria for m in matched_entries[:10]]},
        )

    # Evaluate every matching range.
    match_details: list[str] = []
    no_match_details: list[str] = []
    insufficient_details: list[str] = []
    fixed_candidates: list[str] = []
    matched_cpes: list[str] = []
    os_unconfirmed = False
    os_excluded = False

    user_os = normalize_token(item.os_name)

    for rng in matched_entries:
        outcome, detail = _check_single_range(effective_version, rng)

        if outcome == "match":
            if rng.version_end_excluding:
                fixed_candidates.append(rng.version_end_excluding)
            # Check running-on OS constraint for AND configurations.
            os_nodes = os_context_by_group.get(rng.config_group, [])
            if rng.config_operator.upper() == "AND" and os_nodes:
                if not user_os:
                    os_unconfirmed = True
                    detail += " (Note: configuration requires specific OS/platform context that was not supplied)"
                else:
                    os_hit = any(
                        user_os in normalize_token(n.product)
                        or normalize_token(n.product) in user_os
                        or user_os in normalize_token(n.vendor)
                        for n in os_nodes
                    )
                    if not os_hit:
                        os_excluded = True
                        no_match_details.append(
                            f"Version matched {rng.cpe_criteria}, but OS '{item.os_name}' did not match required platform(s): "
                            + ", ".join(f"{n.vendor}:{n.product}" for n in os_nodes)
                        )
                        continue
            match_details.append(detail)
            matched_cpes.append(rng.cpe_criteria)
        elif outcome == "no_match":
            no_match_details.append(detail)
        else:
            insufficient_details.append(detail)
            matched_cpes.append(rng.cpe_criteria)

    # Only fall back to CVE-wide fixed versions when matched ranges lack explicit bounds
    # and we actually have a match/incomplete evaluation (never report unrelated legacy branch fixes).
    if fixed_candidates:
        fixed_str = ", ".join(dict.fromkeys(fixed_candidates))[:200]
    elif not no_match_details or insufficient_details:
        fixed_str = ", ".join(dict.fromkeys(cve.fixed_versions))[:200]
    else:
        fixed_str = ""

    # Decide final 4-state verdict strictly based on evidence.
    if match_details:
        if parsed_installed.is_distro_packaged or not parsed_installed.valid or os_unconfirmed:
            status: MatchStatus = "potentially_affected"
            caveats: list[str] = []
            if parsed_installed.is_distro_packaged:
                caveats.append(
                    f"version '{effective_version}' carries a distribution package revision "
                    f"('{parsed_installed.distro_suffix or 'epoch'}'); Linux distributions frequently backport fixes "
                    "without changing upstream version numbers"
                )
            if not parsed_installed.valid:
                caveats.append("version string required heuristic parsing")
            if os_unconfirmed:
                caveats.append("OS/platform prerequisite in NVD AND-configuration was not confirmed")
            explanation = (
                f"POTENTIALLY AFFECTED: {match_details[0]}. Classified as potential rather than confirmed because "
                + "; ".join(caveats)
                + "."
            )
        else:
            status = "confirmed_affected"
            explanation = f"CONFIRMED AFFECTED: {match_details[0]} (CPE: {matched_cpes[0] if matched_cpes else display_cpe})."
    elif insufficient_details:
        status = "potentially_affected" if any("wildcard" in d.lower() for d in insufficient_details) else "insufficient_information"
        explanation = (
            f"Product {query_vendor}:{query_product} matches {cve.cve_id}, but version determination is incomplete: "
            f"{insufficient_details[0]}."
        )
    elif no_match_details:
        status = "not_affected"
        explanation = f"NOT AFFECTED based on available version data: {no_match_details[0]}."
        if os_excluded:
            explanation = no_match_details[0]
    else:
        status = "insufficient_information"
        explanation = "No conclusive version-range comparison could be performed."

    return VersionMatchEvaluation(
        cve_id=cve.cve_id,
        vendor=query_vendor,
        product=query_product,
        installed_version=effective_version,
        cpe_uri=matched_cpes[0] if matched_cpes else display_cpe,
        match_status=status,
        fixed_version=fixed_str,
        cvss_score=cve.cvss_score,
        cvss_version=cve.cvss_version,
        cvss_vector=cve.cvss_vector,
        severity=cve.severity,
        is_kev=cve.is_kev,
        explanation=explanation,
        remediation=cve.remediation or (f"Upgrade {query_product} to >= {fixed_str}." if fixed_str else ""),
        evidence={
            "matched_cpes": matched_cpes[:10],
            "match_details": match_details[:5],
            "no_match_details": no_match_details[:5],
            "insufficient_details": insufficient_details[:5],
            "is_distro_packaged": parsed_installed.is_distro_packaged,
            "os_unconfirmed": os_unconfirmed,
        },
    )

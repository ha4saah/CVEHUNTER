"""CVE record normalization engine for NVD 2.0, MITRE CVE v5.1, and GitHub Advisories."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from app.core.cvss_engine import score_to_severity
from app.core.schemas import (
    AffectedProductRange,
    CVSSMetricSummary,
    NormalizedCVE,
    ReferenceItem,
    SeverityLevel,
)
from app.core.version_matcher import parse_cpe23


def parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(value[: len(fmt) + 4].strip(), fmt).replace(
                    tzinfo=timezone.utc
                )
            except ValueError:
                continue
        return None


def classify_reference(
    url: str, tags: list[str] | None = None, source_name: str = ""
) -> tuple[str, str, bool, str | None]:
    """Classify a reference URL into (source_type, reliability, unverified, repository).

    External PoC / Exploit-DB / GitHub repo links are ALWAYS flagged unverified=True.
    """
    tag_set = {t.lower() for t in (tags or [])}
    parsed = urlparse(url or "")
    host = (parsed.netloc or "").lower()
    path = (parsed.path or "").strip("/")
    repo: str | None = None

    if "github.com" in host:
        segs = [s for s in path.split("/") if s]
        if len(segs) >= 2 and segs[0] not in {"advisories", "topics", "search", "orgs"}:
            repo = f"{segs[0]}/{segs[1]}"

    if "cisa.gov" in host or "us-cert" in host:
        return "cisa_advisory", "official", False, repo
    if "nvd.nist.gov" in host or "cve.org" in host or "mitre.org" in host:
        return "official_cve", "official", False, repo
    if "exploit-db.com" in host or "packetstormsecurity.com" in host or "exploit" in tag_set:
        return "exploit_poc", "unverified", True, repo
    if "github.com/advisories" in url.lower() or "ghsa" in source_name.lower():
        return "github_advisory", "high", False, repo
    if "patch" in tag_set or "commit/" in path or "/pull/" in path:
        return "patch", "high", False, repo
    if "vendor advisory" in tag_set or "vendor_advisory" in tag_set:
        return "vendor_advisory", "official", False, repo
    if "github.com" in host and repo:
        if any(k in url.lower() for k in ("poc", "exploit", "cve-", "nuclei", "advisory")):
            return "exploit_poc", "unverified", True, repo
        return "research", "medium", True, repo
    if "third party advisory" in tag_set or "advisory" in path.lower():
        return "third_party", "medium", True, repo
    return "third_party", "unverified", True, repo


def _pick_severity(raw_sev: str | None, score: float | None) -> SeverityLevel:
    if raw_sev:
        upper = raw_sev.strip().upper()
        if upper in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}:
            return upper  # type: ignore[return-value]
    return score_to_severity(score)


def _extract_nvd_cvss(metrics: dict[str, Any]) -> tuple[list[CVSSMetricSummary], CVSSMetricSummary | None]:
    summaries: list[CVSSMetricSummary] = []
    # Preferred order: v4.0 -> v3.1 -> v3.0 -> v2.0
    for key, version_label in [
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ]:
        entries = metrics.get(key) or []
        if not isinstance(entries, list):
            continue
        for entry in entries:
            data = entry.get("cvssData") or {}
            score = data.get("baseScore")
            if score is None:
                continue
            raw_sev = data.get("baseSeverity") or entry.get("baseSeverity")
            summaries.append(
                CVSSMetricSummary(
                    version=str(data.get("version") or version_label),
                    source=str(entry.get("source") or "NVD"),
                    base_score=float(score),
                    severity=_pick_severity(raw_sev, float(score)),
                    vector_string=str(data.get("vectorString") or ""),
                    exploitability_score=(
                        float(entry["exploitabilityScore"])
                        if entry.get("exploitabilityScore") is not None
                        else None
                    ),
                    impact_score=(
                        float(entry["impactScore"]) if entry.get("impactScore") is not None else None
                    ),
                )
            )
    if not summaries:
        return [], None

    # Prefer Primary NVD entry within highest version available.
    ver_rank = {"4.0": 4, "3.1": 3, "3.0": 2, "2.0": 1}
    best = max(
        summaries,
        key=lambda m: (ver_rank.get(m.version, 0), 1 if "nvd" in m.source.lower() else 0),
    )
    return summaries, best


def _walk_nvd_configurations(
    configs: list[dict[str, Any]],
) -> tuple[list[AffectedProductRange], list[str]]:
    ranges: list[AffectedProductRange] = []
    fixed_versions: list[str] = []
    group_counter = 0

    for cfg in configs or []:
        operator = str(cfg.get("operator") or "OR").upper()
        nodes = cfg.get("nodes") or []
        # Check if sibling nodes combine under an AND configuration (e.g. app + running-on OS).
        has_os_node = False
        parsed_nodes: list[tuple[str, list[dict[str, Any]]]] = []
        for node in nodes:
            node_op = str(node.get("operator") or "OR").upper()
            matches = node.get("cpeMatch") or []
            parsed_nodes.append((node_op, matches))
            for m in matches:
                cp = parse_cpe23(m.get("criteria") or "")
                if cp and cp.part == "o":
                    has_os_node = True

        effective_op = "AND" if (operator == "AND" and has_os_node) else operator
        group_id = group_counter
        group_counter += 1

        for node_op, matches in parsed_nodes:
            for m in matches:
                criteria = str(m.get("criteria") or "")
                cp = parse_cpe23(criteria)
                if not cp:
                    continue
                v_start_inc = m.get("versionStartIncluding")
                v_start_exc = m.get("versionStartExcluding")
                v_end_inc = m.get("versionEndIncluding")
                v_end_exc = m.get("versionEndExcluding")
                if v_end_exc and str(v_end_exc) not in fixed_versions:
                    fixed_versions.append(str(v_end_exc))

                ranges.append(
                    AffectedProductRange(
                        vendor=cp.vendor,
                        product=cp.product,
                        cpe_criteria=criteria,
                        part=cp.part,
                        target_version=cp.version,
                        version_start_including=str(v_start_inc) if v_start_inc else None,
                        version_start_excluding=str(v_start_exc) if v_start_exc else None,
                        version_end_including=str(v_end_inc) if v_end_inc else None,
                        version_end_excluding=str(v_end_exc) if v_end_exc else None,
                        os_target=cp.product if cp.part == "o" else None,
                        config_group=group_id,
                        config_operator=effective_op if len(parsed_nodes) > 1 else node_op,
                        vulnerable=bool(m.get("vulnerable", True)),
                    )
                )

    return ranges, fixed_versions


def normalize_nvd_cve(wrapper: dict[str, Any]) -> NormalizedCVE:
    """Convert an NVD API 2.0 vulnerability wrapper object into NormalizedCVE."""
    cve = wrapper.get("cve") if "cve" in wrapper else wrapper
    cve_id = str(cve.get("id") or "").strip().upper()

    descriptions = cve.get("descriptions") or []
    desc_en = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
    if not desc_en and descriptions:
        desc_en = str(descriptions[0].get("value") or "")

    # Extract CWE IDs.
    cwes: list[str] = []
    for weak in cve.get("weaknesses") or []:
        for wd in weak.get("description") or []:
            val = str(wd.get("value") or "").strip()
            if val and val != "NVD-CWE-noinfo" and val not in cwes:
                cwes.append(val)

    # Extract CVSS metrics.
    cvss_metrics, best_cvss = _extract_nvd_cvss(cve.get("metrics") or {})

    # Extract affected products & version ranges.
    affected, fixed_versions = _walk_nvd_configurations(cve.get("configurations") or [])

    # Extract references.
    refs: list[ReferenceItem] = []
    for r in cve.get("references") or []:
        url = str(r.get("url") or "").strip()
        if not url:
            continue
        tags = [str(t) for t in (r.get("tags") or [])]
        src_name = str(r.get("source") or "NVD")
        src_type, reliability, unverified, repo = classify_reference(url, tags, src_name)
        refs.append(
            ReferenceItem(
                cve_id=cve_id,
                title=tags[0] if tags else (repo or urlparse(url).netloc),
                url=url,
                source=src_name,
                source_type=src_type,
                reliability=reliability,
                description=", ".join(tags) if tags else f"Reference from {src_name}",
                repository=repo,
                unverified=unverified,
            )
        )

    # Build a concise human title from CISA vuln name or first sentence.
    title = str(cve.get("cisaVulnerabilityName") or "").strip()
    if not title and desc_en:
        first_sentence = desc_en.split(". ")[0].strip()
        title = first_sentence[:140] + ("…" if len(first_sentence) > 140 else "")

    is_kev = bool(cve.get("cisaExploitAdd"))
    remediation = str(cve.get("cisaRequiredAction") or "").strip()
    if not remediation and fixed_versions:
        remediation = f"Upgrade affected component to version {', '.join(fixed_versions[:4])} or newer where applicable."

    return NormalizedCVE(
        cve_id=cve_id,
        title=title or cve_id,
        description=desc_en.strip(),
        source="NVD",
        vuln_status=str(cve.get("vulnStatus") or "Unknown"),
        published_date=parse_iso_datetime(cve.get("published")),
        last_modified_date=parse_iso_datetime(cve.get("lastModified")),
        cvss_version=best_cvss.version if best_cvss else None,
        cvss_score=best_cvss.base_score if best_cvss else None,
        severity=best_cvss.severity if best_cvss else "UNKNOWN",
        cvss_vector=best_cvss.vector_string if best_cvss else None,
        cvss_metrics=cvss_metrics,
        cwe_ids=cwes,
        affected_products=affected,
        fixed_versions=fixed_versions,
        references=refs,
        remediation=remediation,
        is_kev=is_kev,
        raw_payload=cve,
    )


def normalize_mitre_cve(payload: dict[str, Any]) -> NormalizedCVE:
    """Convert a MITRE CVE Record Format v5.1 JSON payload into NormalizedCVE."""
    meta = payload.get("cveMetadata") or {}
    cve_id = str(meta.get("cveId") or "").strip().upper()
    containers = payload.get("containers") or {}
    cna = containers.get("cna") or {}
    adps = containers.get("adp") or []

    descriptions = cna.get("descriptions") or []
    desc_en = next((d.get("value", "") for d in descriptions if str(d.get("lang", "")).startswith("en")), "")
    if not desc_en and descriptions:
        desc_en = str(descriptions[0].get("value") or "")

    title = str(cna.get("title") or "").strip()
    if not title and desc_en:
        first_sentence = desc_en.split(". ")[0].strip()
        title = first_sentence[:140] + ("…" if len(first_sentence) > 140 else "")

    cwes: list[str] = []
    for pt in cna.get("problemTypes") or []:
        for d in pt.get("descriptions") or []:
            cid = str(d.get("cweId") or "").strip()
            if cid and cid not in cwes:
                cwes.append(cid)

    # Gather CVSS metrics across CNA and ADP containers.
    cvss_metrics: list[CVSSMetricSummary] = []
    all_containers = [cna] + [a for a in adps if isinstance(a, dict)]
    for container in all_containers:
        src_name = str(((container.get("providerMetadata") or {}).get("shortName")) or "MITRE")
        for m in container.get("metrics") or []:
            for k, ver_hint in [("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0")]:
                cv = m.get(k)
                if not isinstance(cv, dict) or cv.get("baseScore") is None:
                    continue
                score = float(cv["baseScore"])
                cvss_metrics.append(
                    CVSSMetricSummary(
                        version=str(cv.get("version") or ver_hint),
                        source=src_name,
                        base_score=score,
                        severity=_pick_severity(cv.get("baseSeverity"), score),
                        vector_string=str(cv.get("vectorString") or ""),
                    )
                )

    ver_rank = {"4.0": 4, "3.1": 3, "3.0": 2, "2.0": 1}
    best_cvss = max(cvss_metrics, key=lambda m: ver_rank.get(m.version, 0)) if cvss_metrics else None

    # Affected products & version ranges from MITRE CNA.
    affected: list[AffectedProductRange] = []
    fixed_versions: list[str] = []
    for idx, item in enumerate(cna.get("affected") or []):
        vendor = str(item.get("vendor") or "").strip().lower().replace(" ", "_")
        product = str(item.get("product") or "").strip().lower().replace(" ", "_")
        if not product or product == "n/a":
            continue
        versions = item.get("versions") or []
        if not versions:
            affected.append(
                AffectedProductRange(
                    vendor=vendor,
                    product=product,
                    cpe_criteria=f"cpe:2.3:a:{vendor or '*'}:{product}:*:*:*:*:*:*:*:*",
                    config_group=idx,
                )
            )
            continue
        for v in versions:
            if str(v.get("status") or "").lower() != "affected":
                continue
            ver_val = str(v.get("version") or "*")
            lt = v.get("lessThan")
            lte = v.get("lessThanOrEqual")
            if lt and str(lt) not in fixed_versions and str(lt) != "*":
                fixed_versions.append(str(lt))
            affected.append(
                AffectedProductRange(
                    vendor=vendor,
                    product=product,
                    cpe_criteria=f"cpe:2.3:a:{vendor or '*'}:{product}:*:*:*:*:*:*:*:*",
                    target_version=ver_val if not (lt or lte) else "*",
                    version_start_including=ver_val if (lt or lte) and ver_val not in {"0", "*"} else None,
                    version_end_excluding=str(lt) if lt and str(lt) != "*" else None,
                    version_end_including=str(lte) if lte and str(lte) != "*" else None,
                    config_group=idx,
                )
            )

    refs: list[ReferenceItem] = []
    for container in all_containers:
        for r in container.get("references") or []:
            url = str(r.get("url") or "").strip()
            if not url:
                continue
            tags = [str(t) for t in (r.get("tags") or [])]
            src_type, reliability, unverified, repo = classify_reference(url, tags, "MITRE")
            refs.append(
                ReferenceItem(
                    cve_id=cve_id,
                    title=str(r.get("name") or (tags[0] if tags else urlparse(url).netloc)),
                    url=url,
                    source="MITRE",
                    source_type=src_type,
                    reliability=reliability,
                    description=", ".join(tags) if tags else "MITRE CVE reference",
                    repository=repo,
                    unverified=unverified,
                )
            )

    remediation = ""
    if fixed_versions:
        remediation = f"Upgrade affected component to version {', '.join(fixed_versions[:4])} or newer."

    return NormalizedCVE(
        cve_id=cve_id,
        title=title or cve_id,
        description=desc_en.strip(),
        source="MITRE",
        vuln_status=str(meta.get("state") or "PUBLISHED"),
        published_date=parse_iso_datetime(meta.get("datePublished")),
        last_modified_date=parse_iso_datetime(meta.get("dateUpdated")),
        cvss_version=best_cvss.version if best_cvss else None,
        cvss_score=best_cvss.base_score if best_cvss else None,
        severity=best_cvss.severity if best_cvss else "UNKNOWN",
        cvss_vector=best_cvss.vector_string if best_cvss else None,
        cvss_metrics=cvss_metrics,
        cwe_ids=cwes,
        affected_products=affected,
        fixed_versions=fixed_versions,
        references=refs,
        remediation=remediation,
        is_kev=False,
        raw_payload=payload,
    )

"""Self-contained HTML report generator using Jinja2 with strict autoescaping."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }}</title>
<style>
  :root {
    --bg: #0b0f17;
    --surface: #141b27;
    --surface-2: #1b2433;
    --border: #243044;
    --text: #e5e9f0;
    --muted: #94a3b8;
    --accent: #be123c;
    --crit: #ef4444;
    --high: #f97316;
    --med: #eab308;
    --low: #22c55e;
    --info: #64748b;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: "Inter", "Segoe UI", "DejaVu Sans", sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.55;
  }
  .container { max-width: 1120px; margin: 0 auto; padding: 32px 24px 64px; }
  .cover {
    background: linear-gradient(135deg, #0e131d 0%, #191321 100%);
    border: 1px solid var(--border); border-left: 6px solid var(--accent);
    border-radius: 10px; padding: 48px 40px; margin-bottom: 28px;
  }
  .brand { font-size: 13px; letter-spacing: 0.18em; text-transform: uppercase; color: #fb7185; font-weight: 700; }
  h1 { margin: 10px 0 8px; font-size: 32px; font-weight: 700; }
  .subtitle { color: var(--muted); margin: 0 0 24px; font-size: 15px; }
  .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; }
  .meta-item { background: rgba(255,255,255,0.03); border: 1px solid var(--border); border-radius: 6px; padding: 10px 14px; }
  .meta-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
  .meta-val { font-size: 14px; font-weight: 600; margin-top: 2px; word-break: break-word; }
  h2 {
    margin: 34px 0 14px; font-size: 19px; border-bottom: 1px solid var(--border);
    padding-bottom: 8px; color: #f1f5f9;
  }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .kpi {
    background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px;
  }
  .kpi-num { font-size: 28px; font-weight: 700; }
  .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
    padding: 20px; margin-bottom: 16px;
  }
  table { width: 100%; border-collapse: collapse; font-size: 13px; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { background: var(--surface-2); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  tr:last-child td { border-bottom: none; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700;
    letter-spacing: 0.04em; text-transform: uppercase;
  }
  .sev-CRITICAL { background: rgba(239,68,68,0.18); color: #fca5a5; border: 1px solid rgba(239,68,68,0.45); }
  .sev-HIGH { background: rgba(249,115,22,0.18); color: #fdba74; border: 1px solid rgba(249,115,22,0.45); }
  .sev-MEDIUM { background: rgba(234,179,8,0.18); color: #fde047; border: 1px solid rgba(234,179,8,0.45); }
  .sev-LOW { background: rgba(34,197,94,0.18); color: #86efac; border: 1px solid rgba(34,197,94,0.45); }
  .sev-NONE, .sev-UNKNOWN { background: rgba(100,116,139,0.2); color: #cbd5e1; border: 1px solid rgba(100,116,139,0.4); }
  .kev-tag { background: rgba(190,18,60,0.25); color: #fda4af; border: 1px solid #be123c; margin-left: 6px; }
  .mono { font-family: "JetBrains Mono", "Cascadia Code", "DejaVu Sans Mono", monospace; font-size: 12px; }
  .finding-card {
    background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--info);
    border-radius: 8px; padding: 16px 20px; margin-bottom: 12px;
  }
  .finding-card.CRITICAL { border-left-color: var(--crit); }
  .finding-card.HIGH { border-left-color: var(--high); }
  .finding-card.MEDIUM { border-left-color: var(--med); }
  .finding-card.LOW { border-left-color: var(--low); }
  .finding-hdr { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 8px; }
  .finding-title { font-size: 15px; font-weight: 700; }
  .small { font-size: 12px; color: var(--muted); }
  ul.refs { margin: 6px 0 0; padding-left: 18px; font-size: 12px; }
  ul.refs li { margin-bottom: 3px; word-break: break-all; }
  a { color: #fb7185; text-decoration: none; }
  a:hover { text-decoration: underline; }
  .footer { margin-top: 40px; padding-top: 16px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); text-align: center; }
  @media print {
    body { background: #fff; color: #111827; }
    .cover, .card, .kpi, .finding-card, table { background: #fff; border-color: #d1d5db; color: #111827; }
    th { background: #f3f4f6; color: #374151; }
    .subtitle, .meta-label, .kpi-label, .small, .footer { color: #4b5563; }
  }
</style>
</head>
<body>
<div class="container">
  <section class="cover">
    <div class="brand">CVEHUNTER — Vulnerability Intelligence &amp; Assessment Framework</div>
    <h1>{{ title }}</h1>
    <p class="subtitle">Research. Detect. Assess. Remediate.</p>
    <div class="meta-grid">
      <div class="meta-item"><div class="meta-label">Target</div><div class="meta-val">{{ session.target or 'local' }}</div></div>
      <div class="meta-item"><div class="meta-label">OS / Environment</div><div class="meta-val">{{ session.os_info or 'Not specified' }}</div></div>
      <div class="meta-item"><div class="meta-label">Prepared By</div><div class="meta-val">{{ author }}</div></div>
      <div class="meta-item"><div class="meta-label">Organization</div><div class="meta-val">{{ organization or 'Independent Assessment' }}</div></div>
      <div class="meta-item"><div class="meta-label">Assessment Date</div><div class="meta-val">{{ session.created_at[:19].replace('T', ' ') }} UTC</div></div>
      <div class="meta-item"><div class="meta-label">Report Generated</div><div class="meta-val">{{ generated_at }}</div></div>
    </div>
  </section>

  <h2>1. Executive Summary &amp; Overview</h2>
  <div class="card">
    <p>{{ executive_summary }}</p>
  </div>
  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-num">{{ summary.total_findings }}</div><div class="kpi-label">Total Findings</div></div>
    <div class="kpi"><div class="kpi-num" style="color:var(--crit)">{{ summary.critical }}</div><div class="kpi-label">Critical</div></div>
    <div class="kpi"><div class="kpi-num" style="color:var(--high)">{{ summary.high }}</div><div class="kpi-label">High</div></div>
    <div class="kpi"><div class="kpi-num" style="color:var(--med)">{{ summary.medium }}</div><div class="kpi-label">Medium</div></div>
    <div class="kpi"><div class="kpi-num" style="color:var(--low)">{{ summary.low }}</div><div class="kpi-label">Low</div></div>
    <div class="kpi"><div class="kpi-num" style="color:#fb7185">{{ summary.kev_count }}</div><div class="kpi-label">CISA KEV Active</div></div>
  </div>

  <h2>2. Scope &amp; Methodology</h2>
  <div class="card">
    <p><strong>Scope:</strong> {{ scope }}</p>
    <p><strong>Methodology:</strong> {{ methodology }}</p>
    <p class="small">Software versions are compared against CPE 2.3 and NVD/MITRE affected-version ranges. Findings distinguish confirmed matches, potentially affected (e.g. distribution backport uncertainty), not affected, and insufficient metadata. No unauthorized exploitation or destructive testing was performed.</p>
  </div>

  <h2>3. Vulnerability Severity Distribution</h2>
  <div class="card">
    <svg width="100%" height="150" viewBox="0 0 600 150" role="img" aria-label="Severity distribution chart">
      {% set max_val = [summary.critical, summary.high, summary.medium, summary.low, 1] | max %}
      {% set bars = [
        ('CRITICAL', summary.critical, '#ef4444', 18),
        ('HIGH', summary.high, '#f97316', 50),
        ('MEDIUM', summary.medium, '#eab308', 82),
        ('LOW', summary.low, '#22c55e', 114)
      ] %}
      {% for label, count, color, y in bars %}
        <text x="8" y="{{ y + 14 }}" fill="#94a3b8" font-size="12" font-weight="600">{{ label }}</text>
        <rect x="105" y="{{ y }}" width="420" height="20" rx="4" fill="#1b2433" />
        <rect x="105" y="{{ y }}" width="{{ (count / max_val * 420) | int }}" height="20" rx="4" fill="{{ color }}" />
        <text x="538" y="{{ y + 15 }}" fill="#e5e9f0" font-size="13" font-weight="700">{{ count }}</text>
      {% endfor %}
    </svg>
  </div>

  <h2>4. Detailed Vulnerability Findings</h2>
  {% if not findings %}
    <div class="card"><p class="small">No vulnerability findings were recorded in this assessment session. No fabricated entries have been inserted.</p></div>
  {% else %}
    {% for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE', 'UNKNOWN'] %}
      {% set group = grouped[sev] %}
      {% if group %}
        <h3>{{ sev }} Findings ({{ group | length }})</h3>
        {% for f in group %}
          {% set det = cve_details.get(f.cve_id, {}) %}
          <div class="finding-card {{ f.severity }}">
            <div class="finding-hdr">
              <div class="finding-title">
                <span class="mono">{{ f.cve_id }}</span> — {{ f.product }} {{ f.installed_version }}
                {% if f.is_kev %}<span class="badge kev-tag">CISA KEV</span>{% endif %}
              </div>
              <div>
                <span class="badge sev-{{ f.severity }}">{{ f.severity }} {{ '%.1f'|format(f.cvss_score) if f.cvss_score is not none else 'N/A' }}</span>
                <span class="badge sev-UNKNOWN">{{ f.match_status.replace('_', ' ') }}</span>
              </div>
            </div>
            {% if det.get('description') %}
              <p>{{ det.get('description') }}</p>
            {% endif %}
            <p class="small"><strong>Match Rationale:</strong> {{ f.explanation }}</p>
            <p class="small">
              <strong>CVSS Vector:</strong> <span class="mono">{{ f.cvss_vector or det.get('cvss_vector') or 'Not available' }}</span> |
              <strong>Fixed Version:</strong> {{ f.fixed_version or 'Not listed' }} |
              <strong>Status:</strong> {{ f.remediation_status }} |
              <strong>Verification:</strong> {{ f.verification_status }}
            </p>
            {% if f.remediation %}
              <p class="small"><strong>Remediation:</strong> {{ f.remediation }}</p>
            {% endif %}
            {% if f.notes %}
              <p class="small"><strong>Analyst Notes:</strong> {{ f.notes }}</p>
            {% endif %}
            {% if det.get('references') %}
              <div class="small"><strong>References:</strong></div>
              <ul class="refs">
                {% for r in det.get('references')[:6] %}
                  <li>
                    <a href="{{ r.url }}" rel="noopener noreferrer">{{ r.url }}</a>
                    ({{ r.source_type }}{% if r.unverified %}, unverified external reference{% endif %})
                  </li>
                {% endfor %}
              </ul>
            {% endif %}
          </div>
        {% endfor %}
      {% endif %}
    {% endfor %}
  {% endif %}

  <h2>5. Safe Verification Evidence</h2>
  {% if not verifications %}
    <div class="card"><p class="small">No active verification checks are linked to this assessment session.</p></div>
  {% else %}
    <table>
      <thead>
        <tr><th>Target</th><th>Check Type</th><th>Result</th><th>Confidence</th><th>Observation</th><th>Timestamp</th></tr>
      </thead>
      <tbody>
        {% for v in verifications %}
          <tr>
            <td class="mono">{{ v.target }}</td>
            <td>{{ v.check_type }}</td>
            <td><span class="badge sev-{{ 'LOW' if v.result == 'not_vulnerable' else ('HIGH' if v.result in ['verified', 'potentially_vulnerable'] else 'UNKNOWN') }}">{{ v.result }}</span></td>
            <td>{{ v.confidence }}</td>
            <td>{{ v.actual_observation }}</td>
            <td class="small">{{ v.timestamp[:19].replace('T', ' ') }}</td>
          </tr>
        {% endfor %}
      </tbody>
    </table>
  {% endif %}

  <h2>6. Conclusion</h2>
  <div class="card">
    <p>{{ conclusion }}</p>
  </div>

  <div class="footer">
    Generated by CVEHUNTER — Vulnerability Intelligence &amp; Assessment Framework.
    All findings originate from recorded assessment evidence and official vulnerability feeds.
  </div>
</div>
</body>
</html>
"""


def _build_executive_summary(session: dict[str, Any], summary: dict[str, Any]) -> str:
    total = int(summary.get("total_findings", 0))
    crit = int(summary.get("critical", 0))
    high = int(summary.get("high", 0))
    med = int(summary.get("medium", 0))
    low = int(summary.get("low", 0))
    kev = int(summary.get("kev_count", 0))
    confirmed = int(summary.get("confirmed_affected", 0))
    potential = int(summary.get("potentially_affected", 0))
    target = session.get("target") or "local target"
    if total == 0:
        return (
            f"The assessment of '{target}' evaluated {summary.get('cves_evaluated', 0)} CVE record(s) "
            f"across {summary.get('items_assessed', 0)} software component(s) and recorded no affected findings."
        )
    return (
        f"This security assessment of '{target}' evaluated {summary.get('items_assessed', 0)} software component(s) "
        f"against {summary.get('cves_evaluated', 0)} CVE record(s), identifying {total} finding(s): "
        f"{crit} Critical, {high} High, {med} Medium, and {low} Low "
        f"({confirmed} confirmed affected, {potential} potentially affected). "
        f"{kev} finding(s) appear in the CISA Known Exploited Vulnerabilities (KEV) catalog and require prioritized remediation."
    )


def generate_html_report(bundle: dict[str, Any], output_path: Path) -> Path:
    session = bundle["session"]
    metadata = bundle.get("metadata") or {}
    findings = session.get("findings") or []
    summary = {
        "items_assessed": session.get("summary", {}).get("items_assessed", len(session.get("inventory", []))),
        "cves_evaluated": session.get("summary", {}).get("cves_evaluated", 0),
        "total_findings": len(findings),
        "confirmed_affected": sum(1 for f in findings if f.get("match_status") == "confirmed_affected"),
        "potentially_affected": sum(1 for f in findings if f.get("match_status") == "potentially_affected"),
        "critical": sum(1 for f in findings if f.get("severity") == "CRITICAL" and f.get("match_status") != "not_affected"),
        "high": sum(1 for f in findings if f.get("severity") == "HIGH" and f.get("match_status") != "not_affected"),
        "medium": sum(1 for f in findings if f.get("severity") == "MEDIUM" and f.get("match_status") != "not_affected"),
        "low": sum(1 for f in findings if f.get("severity") == "LOW" and f.get("match_status") != "not_affected"),
        "kev_count": sum(1 for f in findings if f.get("is_kev") and f.get("match_status") != "not_affected"),
    }
    grouped: dict[str, list[dict[str, Any]]] = {
        k: [] for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN")
    }
    for f in findings:
        key = str(f.get("severity") or "UNKNOWN").upper()
        grouped.setdefault(key, []).append(f)

    env = Environment(autoescape=select_autoescape(["html", "xml"]))
    tmpl = env.from_string(_HTML_TEMPLATE)
    conclusion = metadata.get("conclusion") or (
        "Prioritize remediation for any CISA KEV-listed and confirmed Critical/High findings first, "
        "confirm distribution-backported packages against vendor security advisories, and re-run verification checks after patching."
    )
    html = tmpl.render(
        title=metadata.get("title") or f"CVEHUNTER Security Assessment — {session['name']}",
        author=metadata.get("author") or "Security Analyst",
        organization=metadata.get("organization") or "",
        scope=metadata.get("scope") or f"Target: {session.get('target', 'local')} ({session.get('os_info') or 'OS unspecified'})",
        methodology=metadata.get("methodology")
        or "CPE 2.3 normalization, exact and range-based version matching, NIST NVD / MITRE / CISA KEV correlation, and safe non-destructive verification.",
        executive_summary=_build_executive_summary(session, summary),
        conclusion=conclusion,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        session=session,
        summary=summary,
        findings=findings,
        grouped=grouped,
        verifications=session.get("verifications") or [],
        cve_details=bundle.get("cve_details") or {},
    )
    output_path.write_text(html, encoding="utf-8")
    return output_path

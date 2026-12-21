"""Typer + Rich command-line interface for CVEHUNTER."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from app import __tagline__, __version__
from app.config import load_config
from app.core.cvss_engine import calculate_cvss
from app.core.engine import CVEHunterEngine
from app.core.schemas import SoftwareInventoryItem
from app.logging_config import setup_logging

app = typer.Typer(
    name="cvehunter",
    help=f"CVEHUNTER — Vulnerability Intelligence & Assessment Framework ({__tagline__})",
    add_completion=False,
    no_args_is_help=False,
)
db_app = typer.Typer(help="SQLite database initialization, status, backup, and restore.")
watch_app = typer.Typer(help="Watchlist management and alert checking.")
app.add_typer(db_app, name="db")
app.add_typer(watch_app, name="watchlist")

console = Console()


def _init_engine() -> CVEHunterEngine:
    cfg = load_config()
    cfg.ensure_directories()
    setup_logging(log_file=cfg.log_file, level=cfg.log_level, console=False)
    return CVEHunterEngine(cfg)


def _sev_color(sev: str) -> str:
    return {
        "CRITICAL": "bold red",
        "HIGH": "bold dark_orange",
        "MEDIUM": "yellow",
        "LOW": "green",
    }.get((sev or "").upper(), "dim")


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"[bold red]CVEHUNTER[/bold red] v{__version__} — {__tagline__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def default_entry(
    ctx: typer.Context,
    version: bool = typer.Option(
        False, "--version", "-V", callback=_version_callback, is_eager=True, help="Show version and exit."
    ),
) -> None:
    """Launch the desktop GUI when invoked without subcommands."""
    if ctx.invoked_subcommand is not None:
        return
    # If running headless on Linux without DISPLAY/WAYLAND, show helpful CLI status instead of crashing.
    if os.name != "nt" and not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
        console.print(
            Panel(
                f"[bold]CVEHUNTER v{__version__}[/bold] — {__tagline__}\n\n"
                "No graphical display detected (DISPLAY/WAYLAND_DISPLAY unset).\n"
                "Run [cyan]cvehunter --help[/cyan] for CLI commands, or start inside a desktop session.",
                title="Headless Mode",
                border_style="red",
            )
        )
        raise typer.Exit(0)
    from app.main import launch_gui

    raise typer.Exit(launch_gui())


@app.command()
def gui() -> None:
    """Launch the PySide6 CVEHUNTER desktop interface."""
    from app.main import launch_gui

    raise typer.Exit(launch_gui())


@app.command()
def status() -> None:
    """Test connectivity to NVD, CISA KEV, MITRE, and GitHub APIs and show DB metrics."""
    engine = _init_engine()
    try:
        db_stats = engine.db.stats()
        console.print(
            Panel(
                f"Database: [cyan]{db_stats['db_path']}[/cyan] ({db_stats['size_bytes']} bytes)\n"
                f"CVEs Indexed: [bold]{db_stats['cve_records']}[/bold] | "
                f"CISA KEV: [bold]{db_stats['kev_entries']}[/bold] | "
                f"Assessments: [bold]{db_stats['assessment_sessions']}[/bold] | "
                f"Findings: [bold]{db_stats['assessment_findings']}[/bold]",
                title=f"CVEHUNTER v{__version__} Status",
                border_style="red",
            )
        )
        table = Table(title="External Intelligence API Connectivity")
        table.add_column("Source", style="bold")
        table.add_column("Status")
        table.add_column("Latency")
        table.add_column("Details")
        for res in engine.test_all_apis():
            st = "[green]CONNECTED[/green]" if res.connected else "[red]OFFLINE[/red]"
            lat = f"{res.latency_ms:.0f} ms" if res.latency_ms is not None else "—"
            table.add_row(res.source, st, lat, res.message)
        console.print(table)
    finally:
        engine.close()


@app.command()
def search(
    query: str = typer.Argument("", help="Keyword or CVE ID to search for."),
    vendor: str = typer.Option("", "--vendor", "-v", help="Filter by vendor."),
    product: str = typer.Option("", "--product", "-p", help="Filter by product."),
    severity: Optional[str] = typer.Option(None, "--severity", "-s", help="CRITICAL, HIGH, MEDIUM, or LOW."),
    kev: bool = typer.Option(False, "--kev", help="Show only CISA KEV entries."),
    live: bool = typer.Option(False, "--live", help="Query NIST NVD API live and index results locally."),
    limit: int = typer.Option(20, "--limit", "-n", help="Maximum results."),
) -> None:
    """Search CVEs locally or live against NIST NVD API 2.0."""
    engine = _init_engine()
    try:
        cve_filter = query if query.upper().startswith("CVE-") else ""
        kw_filter = "" if cve_filter else query
        if live:
            rows, total, warn = engine.intel.search_live_and_index(
                query=kw_filter, cve_id=cve_filter, vendor=vendor, product=product,
                severity=severity, kev_only=kev, page=1, page_size=limit,
            )
            if warn:
                console.print(f"[yellow]Warning:[/yellow] {warn}")
        else:
            rows, total = engine.intel.search_local(
                query=kw_filter, cve_id=cve_filter, vendor=vendor, product=product,
                severity=severity, kev_only=kev, page=1, page_size=limit,
            )
        table = Table(title=f"CVE Search Results ({len(rows)} of {total})")
        table.add_column("CVE ID", style="bold cyan", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Score", justify="right")
        table.add_column("KEV", justify="center")
        table.add_column("Published")
        table.add_column("Title")
        for r in rows:
            sev = str(r.get("severity") or "UNKNOWN")
            score = f"{r['cvss_score']:.1f}" if r.get("cvss_score") is not None else "—"
            table.add_row(
                r["cve_id"],
                f"[{_sev_color(sev)}]{sev}[/{_sev_color(sev)}]",
                score,
                "[red]YES[/red]" if r.get("is_kev") else "no",
                str(r.get("published_date") or "")[:10],
                str(r.get("title") or "")[:72],
            )
        console.print(table)
    finally:
        engine.close()


@app.command()
def cve(
    cve_id: str = typer.Argument(..., help="CVE identifier, e.g. CVE-2021-44228"),
    live: bool = typer.Option(False, "--live", help="Force live refresh from NVD / MITRE."),
) -> None:
    """Display detailed information for a specific CVE."""
    engine = _init_engine()
    try:
        item = engine.intel.get_cve(cve_id, live=live)
        if item is None:
            console.print(f"[yellow]No record found for {cve_id}. Try adding --live.[/yellow]")
            raise typer.Exit(1)
        kev = engine.intel.get_kev_entry(item.cve_id)
        body = (
            f"[bold]Title:[/bold] {item.title}\n"
            f"[bold]Source:[/bold] {item.source} | [bold]Status:[/bold] {item.vuln_status}\n"
            f"[bold]Severity:[/bold] [{_sev_color(item.severity)}]{item.severity}[/{_sev_color(item.severity)}] "
            f"(CVSS v{item.cvss_version or '?'}: {item.cvss_score if item.cvss_score is not None else 'N/A'})\n"
            f"[bold]Vector:[/bold] {item.cvss_vector or 'N/A'}\n"
            f"[bold]CWE:[/bold] {', '.join(item.cwe_ids) or 'N/A'}\n"
            f"[bold]Fixed Versions:[/bold] {', '.join(item.fixed_versions[:8]) or 'Not listed'}\n"
            f"[bold]CISA KEV:[/bold] {'[red]ACTIVE[/red] (Due: ' + kev['due_date'] + ')' if kev else ('[red]YES[/red]' if item.is_kev else 'No')}\n\n"
            f"{item.description}"
        )
        console.print(Panel(body, title=f"[bold cyan]{item.cve_id}[/bold cyan]", border_style="red"))
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(2)
    finally:
        engine.close()


@app.command()
def scan(
    product: str = typer.Option(..., "--product", "-p", help="Software product name (e.g. openssh, log4j, nginx)."),
    version: str = typer.Option(..., "--version", "-v", help="Installed version (e.g. 2.14.1, 8.9p1)."),
    vendor: str = typer.Option("", "--vendor", help="Vendor name (e.g. apache, openbsd)."),
    os_name: str = typer.Option("", "--os", help="Operating system context (optional)."),
    cpe: str = typer.Option("", "--cpe", help="Explicit CPE 2.3 URI (optional)."),
    name: str = typer.Option("CLI Software Assessment", "--name", help="Assessment session name."),
    target: str = typer.Option("local", "--target", help="Target label."),
    live: bool = typer.Option(False, "--live", help="Query NVD API 2.0 live before matching."),
    no_save: bool = typer.Option(False, "--no-save", help="Do not save session to SQLite."),
    include_not_affected: bool = typer.Option(False, "--all", help="Include not_affected evaluations."),
) -> None:
    """Assess an installed software version against vulnerable CPE version ranges."""
    engine = _init_engine()
    try:
        res = engine.assessment.assess_inventory(
            items=[SoftwareInventoryItem(vendor=vendor, product=product, version=version, os_name=os_name, cpe=cpe)],
            session_name=name,
            target=target,
            os_info=os_name,
            live=live,
            save=not no_save,
            include_not_affected=include_not_affected,
        )
        for w in res["warnings"]:
            console.print(f"[yellow]Warning:[/yellow] {w}")
        s = res["summary"]
        console.print(
            Panel(
                f"Session ID: [bold]{res['session_id'] or '(not saved)'}[/bold] | "
                f"Evaluated: {s['cves_evaluated']} CVE(s) | Findings: {s['total_findings']}\n"
                f"Confirmed: [red]{s['confirmed_affected']}[/red] | "
                f"Potential: [yellow]{s['potentially_affected']}[/yellow] | "
                f"Insufficient: {s['insufficient_information']} | "
                f"KEV: [red]{s['kev_count']}[/red]",
                title=f"Assessment: {name}",
                border_style="red",
            )
        )
        if res["findings"]:
            table = Table()
            table.add_column("CVE ID", style="cyan", no_wrap=True)
            table.add_column("Status", no_wrap=True)
            table.add_column("Severity")
            table.add_column("Score", justify="right")
            table.add_column("Fixed")
            table.add_column("Rationale")
            for f in res["findings"]:
                sev = f["severity"]
                sc = f"{f['cvss_score']:.1f}" if f["cvss_score"] is not None else "—"
                table.add_row(
                    f["cve_id"],
                    f["match_status"],
                    f"[{_sev_color(sev)}]{sev}[/{_sev_color(sev)}]",
                    sc,
                    f["fixed_version"] or "—",
                    f["explanation"][:80],
                )
            console.print(table)
    finally:
        engine.close()


@app.command()
def cvss(vector: str = typer.Argument(..., help="CVSS 3.1, 4.0, or 2.0 vector string.")) -> None:
    """Validate and calculate an official CVSS score from a vector string."""
    try:
        res = calculate_cvss(vector)
    except ValueError as exc:
        console.print(f"[red]Invalid vector:[/red] {exc}")
        raise typer.Exit(2)
    console.print(
        Panel(
            f"[bold]Version:[/bold] CVSS {res.version}\n"
            f"[bold]Vector:[/bold] [cyan]{res.vector_string}[/cyan]\n"
            f"[bold]Base Score:[/bold] [{_sev_color(res.severity)}]{res.base_score:.1f} ({res.severity})[/{_sev_color(res.severity)}]\n"
            + (f"[bold]Exploitability Subscore:[/bold] {res.exploitability_subscore}\n" if res.exploitability_subscore is not None else "")
            + (f"[bold]Impact Subscore:[/bold] {res.impact_subscore}\n" if res.impact_subscore is not None else "")
            + (f"[bold]Nomenclature:[/bold] {res.nomenclature}\n" if res.nomenclature else "")
            + (f"[bold]MacroVector:[/bold] {res.macro_vector}" if res.macro_vector else ""),
            title="CVSS Calculator",
            border_style="red",
        )
    )


@app.command()
def sync(
    kev: bool = typer.Option(True, "--kev/--no-kev", help="Synchronize CISA KEV catalog."),
    recent_days: int = typer.Option(0, "--recent-days", help="Also fetch NVD CVEs modified in the last N days."),
    limit: int = typer.Option(40, "--limit", help="Max recent NVD CVEs to pull."),
) -> None:
    """Synchronize local vulnerability databases from CISA KEV and/or NIST NVD."""
    engine = _init_engine()
    try:
        if kev:
            console.print("Synchronizing CISA Known Exploited Vulnerabilities catalog…")
            res = engine.intel.sync_cisa_kev()
            console.print(
                f"[green]KEV Sync complete:[/green] total={res['total']}, "
                f"added={res['added']}, updated={res['updated']} (v{res['catalog_version']})"
            )
        if recent_days > 0:
            console.print(f"Fetching NVD CVEs modified in the last {recent_days} day(s)…")
            n = engine.intel.sync_recent_nvd(days=recent_days, limit=limit)
            console.print(f"[green]NVD Sync complete:[/green] indexed {n} CVE record(s).")
    except Exception as exc:
        console.print(f"[red]Sync failed:[/red] {exc}")
        raise typer.Exit(1)
    finally:
        engine.close()


@app.command()
def kev(
    query: str = typer.Option("", "--search", "-q", help="Search KEV text/CVE ID."),
    vendor: str = typer.Option("", "--vendor", "-v", help="Filter by vendor."),
    ransomware: bool = typer.Option(False, "--ransomware", help="Only known ransomware-linked KEVs."),
    do_sync: bool = typer.Option(False, "--sync", help="Sync catalog first."),
    limit: int = typer.Option(25, "--limit", "-n"),
) -> None:
    """Browse and search the CISA Known Exploited Vulnerabilities catalog."""
    engine = _init_engine()
    try:
        if do_sync:
            res = engine.intel.sync_cisa_kev()
            console.print(f"[green]Synced {res['total']} KEV entries.[/green]")
        rows = engine.intel.search_kev(query=query, vendor=vendor, ransomware_only=ransomware, limit=limit)
        table = Table(title=f"CISA KEV Entries ({len(rows)})")
        table.add_column("CVE ID", style="bold red", no_wrap=True)
        table.add_column("Vendor")
        table.add_column("Product")
        table.add_column("Added")
        table.add_column("Due")
        table.add_column("Ransomware")
        for r in rows:
            table.add_row(
                r["cve_id"], r["vendor_project"], r["product"],
                r["date_added"], r["due_date"], r["known_ransomware_campaign_use"],
            )
        console.print(table)
    finally:
        engine.close()


@app.command("verify-headers")
def verify_headers(
    url: str = typer.Argument(..., help="Target HTTP(S) URL."),
    confirm_authorized: bool = typer.Option(
        False, "--confirm-authorized", help="Explicitly confirm you own or are authorized to assess this target."
    ),
    allow_external: bool = typer.Option(False, "--allow-external", help="Disable Safe Lab Mode restriction."),
) -> None:
    """Run safe non-destructive HTTP security header inspection."""
    engine = _init_engine()
    try:
        rows = engine.verification.run_http_headers(
            url=url, confirmed_authorized=confirm_authorized, safe_lab_mode=not allow_external
        )
        table = Table(title=f"HTTP Header Audit: {url}")
        table.add_column("Check")
        table.add_column("Result")
        table.add_column("Observation")
        for r in rows:
            table.add_row(r["check_type"], r["result"], r["actual_observation"][:85])
        console.print(table)
    except Exception as exc:
        console.print(f"[red]Blocked / Error:[/red] {exc}")
        raise typer.Exit(2)
    finally:
        engine.close()


@app.command("verify-tls")
def verify_tls(
    host: str = typer.Argument(..., help="Target hostname or IP."),
    port: int = typer.Option(443, "--port", "-p"),
    confirm_authorized: bool = typer.Option(False, "--confirm-authorized"),
    allow_external: bool = typer.Option(False, "--allow-external"),
) -> None:
    """Run safe read-only TLS protocol, cipher, and certificate inspection."""
    engine = _init_engine()
    try:
        rows = engine.verification.run_tls_inspection(
            host=host, port=port, confirmed_authorized=confirm_authorized, safe_lab_mode=not allow_external
        )
        table = Table(title=f"TLS Inspection: {host}:{port}")
        table.add_column("Check")
        table.add_column("Result")
        table.add_column("Observation")
        for r in rows:
            table.add_row(r["check_type"], r["result"], r["actual_observation"])
        console.print(table)
    except Exception as exc:
        console.print(f"[red]Blocked / Error:[/red] {exc}")
        raise typer.Exit(2)
    finally:
        engine.close()


@app.command("verify-banner")
def verify_banner(
    host: str = typer.Argument(..., help="Target hostname or IP."),
    port: int = typer.Argument(..., help="TCP port to read banner from."),
    confirm_authorized: bool = typer.Option(False, "--confirm-authorized"),
    allow_external: bool = typer.Option(False, "--allow-external"),
) -> None:
    """Passively read a TCP service greeting banner (no payloads)."""
    engine = _init_engine()
    try:
        rows = engine.verification.run_banner_check(
            host=host, port=port, confirmed_authorized=confirm_authorized, safe_lab_mode=not allow_external
        )
        console.print_json(json.dumps(rows[0], default=str))
    except Exception as exc:
        console.print(f"[red]Blocked / Error:[/red] {exc}")
        raise typer.Exit(2)
    finally:
        engine.close()


@app.command()
def history(limit: int = typer.Option(20, "--limit", "-n")) -> None:
    """List saved assessment sessions."""
    engine = _init_engine()
    try:
        rows = engine.history.list_sessions(limit=limit)
        table = Table(title=f"Assessment History ({len(rows)})")
        table.add_column("ID", justify="right")
        table.add_column("Name", style="bold")
        table.add_column("Target")
        table.add_column("Findings", justify="right")
        table.add_column("Created")
        for r in rows:
            table.add_row(str(r["id"]), r["name"], r["target"], str(r["finding_count"]), r["created_at"][:19])
        console.print(table)
    finally:
        engine.close()


@app.command()
def report(
    session_id: int = typer.Argument(..., help="Assessment session ID from `cvehunter history`."),
    fmt: str = typer.Option("pdf", "--format", "-f", help="pdf | html | json | csv"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path."),
    author: str = typer.Option("Security Analyst", "--author"),
    organization: str = typer.Option("", "--org"),
) -> None:
    """Generate a professional PDF, HTML, JSON, or CSV assessment report."""
    engine = _init_engine()
    try:
        ext = fmt.strip().lower()
        out_path = output or (engine.config.exports_dir / f"cvehunter_report_{session_id}.{ext}")
        saved = engine.export_report(
            session_id=session_id,
            output_path=out_path,
            fmt=ext,
            metadata={"author": author, "organization": organization},
        )
        console.print(f"[green]Report generated:[/green] {saved}")
    except Exception as exc:
        console.print(f"[red]Report error:[/red] {exc}")
        raise typer.Exit(1)
    finally:
        engine.close()


@app.command()
def api(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (defaults to localhost only)."),
    port: int = typer.Option(8765, "--port", help="TCP port."),
) -> None:
    """Start the optional local FastAPI REST backend."""
    import uvicorn

    from app.api.server import create_app

    engine = _init_engine()
    fastapi_app = create_app(engine)
    console.print(f"Starting CVEHUNTER local API at [cyan]http://{host}:{port}/docs[/cyan]")
    uvicorn.run(fastapi_app, host=host, port=port, log_level="info")


@db_app.command("info")
def db_info() -> None:
    engine = _init_engine()
    try:
        console.print_json(json.dumps(engine.db.stats(), indent=2))
    finally:
        engine.close()


@db_app.command("backup")
def db_backup(destination: Path = typer.Argument(..., help="Backup file path.")) -> None:
    engine = _init_engine()
    try:
        saved = engine.db.backup(destination)
        console.print(f"[green]Backup saved:[/green] {saved}")
    finally:
        engine.close()


@db_app.command("restore")
def db_restore(backup_file: Path = typer.Argument(..., help="Backup file path to restore.")) -> None:
    engine = _init_engine()
    try:
        safety = engine.db.restore(backup_file)
        console.print(f"[green]Database restored.[/green] Previous DB safety copy: {safety}")
    finally:
        engine.close()


@watch_app.command("list")
def watch_list() -> None:
    engine = _init_engine()
    try:
        rows = engine.watchlist.list_items()
        table = Table(title="Watchlist Rules")
        table.add_column("ID", justify="right")
        table.add_column("Type")
        table.add_column("Value")
        table.add_column("Enabled")
        table.add_column("Last Checked")
        for r in rows:
            table.add_row(str(r["id"]), r["entry_type"], r["value"], str(r["enabled"]), r["last_checked_at"][:19])
        console.print(table)
    finally:
        engine.close()


@watch_app.command("add")
def watch_add(
    entry_type: str = typer.Argument(..., help="cve | vendor | product | severity | kev"),
    value: str = typer.Argument("", help="Value to watch (optional for kev)."),
    min_severity: Optional[str] = typer.Option(None, "--min-severity"),
) -> None:
    engine = _init_engine()
    try:
        wid = engine.watchlist.add_item(entry_type, value, min_severity=min_severity)
        console.print(f"[green]Added watchlist rule ID {wid}.[/green]")
    finally:
        engine.close()


@watch_app.command("check")
def watch_check(live: bool = typer.Option(False, "--live")) -> None:
    engine = _init_engine()
    try:
        res = engine.watchlist.check_watchlist(live=live)
        console.print_json(json.dumps(res, indent=2))
    finally:
        engine.close()


def main() -> None:
    app()


if __name__ == "__main__":
    main()

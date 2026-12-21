# CVEHUNTER Architecture

CVEHUNTER follows a local-first layered architecture where the PySide6 Desktop UI, Typer/Rich CLI, and optional FastAPI REST backend all share a single `CVEHunterEngine` facade.

```mermaid
flowchart TD
    GUI["PySide6 Desktop UI (Primary)"] --> ENGINE["CVEHunterEngine Facade"]
    CLI["Typer + Rich CLI"] --> ENGINE
    API["Optional FastAPI Local API"] --> ENGINE

    ENGINE --> INTEL["IntelligenceService"]
    ENGINE --> ASSESS["AssessmentService"]
    ENGINE --> VERIFY["VerificationService"]
    ENGINE --> EXPLOIT["ExploitIntelService"]
    ENGINE --> HIST["HistoryService"]
    ENGINE --> WATCH["WatchlistService"]
    ENGINE --> REP["Reporting Engine (PDF / HTML / JSON / CSV)"]

    INTEL --> NVD["NVD API 2.0 Client"]
    INTEL --> KEV["CISA KEV Client (+ GitHub Mirror)"]
    INTEL --> MITRE["MITRE CVE AWG v5.1 Client"]
    EXPLOIT --> GH["GitHub Advisories Client (Metadata Only)"]

    ASSESS --> VM["CPE 2.3 & Version Matcher"]
    INTEL --> PROC["CVE Normalizer"]
    ENGINE --> CVSS["CVSS 3.1 / 4.0 Engine (FIRST-compliant)"]
    VERIFY --> SAFE["Safe Non-Destructive Verifier"]

    INTEL --> DB["SQLite (WAL Mode + Migrations)"]
    ASSESS --> DB
    VERIFY --> DB
    EXPLOIT --> DB
    HIST --> DB
    WATCH --> DB
```

## Key Engineering Decisions

1. **Desktop-First, Zero Multi-Service Setup:** Users launch `cvehunter` and work immediately; no background server daemon is required. The FastAPI backend (`cvehunter api`) is strictly optional and localhost-bound.
2. **Accurate CPE 2.3 & Version Range Matching:** Evaluates inclusive/exclusive version bounds, OpenSSH portable (`8.9p1`), OpenSSL letter patches (`1.1.1k`), and Debian/Ubuntu/Kali backport suffixes (`1:9.2p1-2+deb12u3`). Distribution-packaged versions are flagged `potentially_affected` with an explicit explanation rather than blindly confirmed.
3. **Fail-Safe Defensive Verification:** Active checks enforce an explicit `confirmed_authorized=True` gate and default `safe_lab_mode=True` (localhost/RFC1918 only). No exploitation payloads, credential testing, or PoC downloads exist anywhere in the codebase.
4. **Secret Hygiene:** API keys (`NVD_API_KEY`, `GITHUB_TOKEN`) are read from environment variables or a `0600` user `.env` file. `CVEHunterEngine.set_setting()` rejects secret key names from SQLite `application_settings`.
5. **Real Data Integrity:** Every KPI card, chart, table, and report reads exclusively from SQLite or live upstream responses. Empty states appear cleanly when no records are indexed yet.

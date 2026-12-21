# CVEHUNTER — Vulnerability Intelligence & Assessment Framework

> **Research. Detect. Assess. Remediate.**

CVEHUNTER is a local-first Python cybersecurity desktop application (with a full Typer/Rich CLI and optional localhost-only FastAPI backend) designed for vulnerability research, CPE 2.3 software version assessment, official CVSS 3.1/4.0 scoring, safe non-destructive verification, CISA KEV monitoring, reference discovery, and executive reporting.

All statistics, charts, tables, and reports are backed strictly by SQLite and live official intelligence feeds — zero fabricated CVEs, zero hardcoded metrics, zero simulated scans, and zero placeholder buttons.

---

## Screenshots

*All screenshots below were captured directly from the running PySide6 desktop interface populated with live data retrieved from NIST NVD 2.0, CISA KEV (`v2026.12.18`), MITRE CVE AWG v5.1, and GitHub Security Advisories.*

| Dashboard | CVE Intelligence |
| :---: | :---: |
| ![Dashboard](screenshots/dashboard.png) | ![CVE Intelligence](screenshots/cve_intelligence.png) |

| Software Version Assessment | CVSS 4.0 Calculator |
| :---: | :---: |
| ![Software Assessment](screenshots/software_assessment.png) | ![CVSS Calculator](screenshots/cvss_calculator.png) |

| CISA KEV Intelligence | Safe Verification Lab |
| :---: | :---: |
| ![CISA KEV](screenshots/cisa_kev.png) | ![Verification Lab](screenshots/verification_lab.png) |

| Exploit & Reference Intelligence | Report Generator |
| :---: | :---: |
| ![Exploit Intelligence](screenshots/exploit_intelligence.png) | ![Reports](screenshots/reports.png) |

---

## Key Features

- **CVE Intelligence (NVD 2.0 + MITRE CVE v5.1):** Search locally or live by CVE ID, keyword, vendor, product, severity, CVSS minimum, publication date, KEV status, and bookmarks. Includes pagination, rate-limit handling, offline fallback, personal research notes, and cross-module navigation.
- **Official CVSS 3.1 & 4.0 Calculator:** Powered by Red Hat Product Security's FIRST-compliant `cvss` library. Supports interactive metric selection, manual vector validation, semicircular severity gauge, subscores/MacroVector display, and persistent calculation history.
- **Accurate Software Version Assessment:** Normalizes vendor/product names to CPE 2.3, evaluates inclusive/exclusive version boundaries, OpenSSH portable versions (`8.9p1`), OpenSSL letter patches (`1.1.1k`), multi-branch fixed versions, AND/OS configuration contexts, and Debian/Ubuntu/Kali backport suffixes (`potentially_affected` instead of blind false positives).
- **Safe Non-Destructive Verification Lab:** Enforces an explicit target authorization gate and default Safe Lab Mode (localhost/RFC1918 only). Audits HTTP security headers, TLS protocol/ciphers/certificates, passive TCP service banners, and static config files — **never** performs exploitation, credential theft, or destructive actions.
- **Exploit & Reference Intelligence:** Aggregates official advisories, patches, GitHub Security Advisories, Exploit-DB references, and public GitHub repository metadata links. External PoC links are clearly marked `unverified` and are **never downloaded or executed**.
- **CISA KEV Intelligence:** Synchronizes the official CISA Known Exploited Vulnerabilities catalog (with official `cisagov/kev-data` mirror fallback), tracks ransomware campaign status and remediation due dates, and highlights overlap with saved assessments.
- **Assessment History & Remediation Tracking:** Persistent SQLite storage with workflow statuses (`open`, `in_progress`, `mitigated`, `accepted_risk`, `false_positive`), analyst comments, filtering, confirmation-gated deletion, and report export.
- **Executive Report Generator:** Exports **PDF** (ReportLab cover page + charts + grouped findings), self-contained **HTML** (Jinja2 autoescaped / XSS-safe + inline SVG chart), **JSON**, and **CSV** (formula-injection neutralized).
- **Watchlist & Alerts:** Monitors CVE IDs, vendors, products, severity thresholds, and CISA KEV additions with configurable polling intervals and local notifications.

---

## Architecture

```mermaid
flowchart LR
    UI["PySide6 Desktop UI"] --> CORE["CVEHunterEngine"]
    CLI["Typer + Rich CLI"] --> CORE
    API["Optional FastAPI API"] --> CORE
    CORE --> MODS["Intelligence · Assessment · Verification · Exploit Intel · History · Watchlist · Reports"]
    MODS --> DB["SQLite (WAL + Migrations)"]
    MODS --> EXT["NIST NVD 2.0 · CISA KEV · MITRE v5.1 · GitHub Advisories"]
```

See [docs/architecture.md](docs/architecture.md) for the detailed design diagram and module responsibilities.

---

## Technology Stack

- **Language:** Python 3.11+
- **Desktop UI:** PySide6 (Qt 6) with custom QPainter vector charts, gauge, and icons
- **Backend / API:** FastAPI (optional localhost-only REST server) + Pydantic v2
- **Database:** SQLAlchemy 2.x + SQLite (WAL mode, versioned migrations, online backup/restore)
- **Vulnerability Scoring:** `cvss` (FIRST-compliant CVSS 2.0 / 3.1 / 4.0)
- **HTTP & Resilience:** `httpx` with sliding-window rate limiter & exponential backoff retries
- **CLI:** Typer + Rich
- **Reporting:** ReportLab (PDF), Jinja2 (HTML), stdlib JSON/CSV
- **Testing:** `pytest` + `pytest-asyncio`

---

## Installation (Kali Linux)

```bash
chmod +x install.sh
sudo ./install.sh
```

Launch with one command (no `root` required for normal operation):

```bash
cvehunter
```

The installer detects Kali Linux/Debian, installs required Qt/XCB OS packages, builds an isolated virtual environment at `/opt/cvehunter/.venv` (never uses `sudo pip`), initializes `~/.local/share/cvehunter/cvehunter.db` owned by your user, and registers `/usr/local/bin/cvehunter`.

To uninstall (preserving your assessment database, notes, and reports):

```bash
chmod +x uninstall.sh
sudo ./uninstall.sh
```

See [docs/installation.md](docs/installation.md) for full instructions, Windows/macOS development setup, and troubleshooting.

---

## CLI Usage & Commands

```bash
cvehunter --version
cvehunter --help
cvehunter gui
cvehunter status
cvehunter sync --kev --recent-days 7 --limit 30
cvehunter search log4j --live
cvehunter cve CVE-2021-44228 --live
cvehunter scan --vendor apache --product log4j --version 2.14.1 --live
cvehunter cvss "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N"
cvehunter kev --ransomware --limit 20
cvehunter verify-headers http://127.0.0.1:8000 --confirm-authorized
cvehunter verify-tls 127.0.0.1 --port 443 --confirm-authorized
cvehunter verify-banner 127.0.0.1 22 --confirm-authorized
cvehunter history
cvehunter report 1 --format pdf --output ./assessment.pdf
cvehunter watchlist list
cvehunter db info
cvehunter db backup ./backup.db
cvehunter api --host 127.0.0.1 --port 8765
```

See [docs/user_guide.md](docs/user_guide.md) and [docs/api_reference.md](docs/api_reference.md).

---

## API Configuration

Secrets are never hardcoded or stored in SQLite. Configure optional credentials in `~/.config/cvehunter/.env` (`chmod 0600`) or environment variables:

| Variable | Purpose |
| --- | --- |
| `NVD_API_KEY` | Raises NIST NVD 2.0 limit from 5 to 50 requests / 30s |
| `GITHUB_TOKEN` | Raises GitHub Advisory & repo metadata rate limit |
| `CVEHUNTER_HOME` | Optional custom data directory |
| `CVEHUNTER_DB_PATH` | Optional custom SQLite file path |

---

## Example Assessment

Sample inventories are provided in [examples/sample_inventory.json](examples/sample_inventory.json) and [examples/sample_inventory.csv](examples/sample_inventory.csv). You can import them directly in the **Software Assessment** tab or run:

```bash
cvehunter scan --vendor openbsd --product openssh --version 8.9p1 --os debian --live
```

---

## Testing

```bash
pytest
```

The automated test suite covers CVSS 3.1/4.0 scoring, CPE 2.3 normalization & multi-range version matching, Debian backport classification, NVD/MITRE/CISA KEV/GitHub parsing & offline fallback, FastAPI endpoints, SQLite migrations/deduplication/backup/restore, safe verification authorization gates, PDF/HTML/JSON/CSV report security & integrity, and CLI commands.

---

## Security Considerations & Limitations

- **Authorized Use Only:** Only run Verification Lab checks against systems you own or have explicit written authorization to assess.
- **No Exploitation:** CVEHUNTER does not download, compile, store, or execute exploit code or destructive payloads.
- **Distribution Backports:** Debian/Ubuntu/Kali package revisions (e.g., `1:9.2p1-2+deb12u3`) often carry backported security patches without changing upstream version numbers; CVEHUNTER intentionally classifies these as `potentially_affected` pending OS vendor advisory confirmation.
- **Kali Linux Validation Notice:** `install.sh` and `uninstall.sh` were syntax-checked via `bash -n` with LF line endings and follow Debian/Kali packaging best practices (`/opt/cvehunter/.venv`, no `sudo pip`). Full automated tests, live API syncs, report exports, and UI screenshots were verified on Python 3.14 (Windows); test inside a live Kali VM/container after cloning to validate local desktop/X11 integration.
- **NVD Rate Limits:** Unauthenticated NVD API 2.0 queries are strictly limited to 5 requests per 30-second window. Supply a free `NVD_API_KEY` for heavier scans.

---

## Contributing & License

Pull requests and issue reports are welcome. Please run `pytest` and avoid committing `.env` files, databases, or generated reports.

Licensed under the [MIT License](LICENSE).

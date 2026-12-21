# CVEHUNTER User Guide

## Desktop Modules

1. **Dashboard:** Displays live KPI cards (indexed CVEs, severity breakdown, CISA KEV count), severity donut chart, top affected products chart, 14-day indexing/assessment activity timeline, and quick sync buttons (**Sync CISA KEV**, **Fetch Recent NVD**).
2. **CVE Intelligence:** Search local SQLite index or NIST NVD 2.0 live API with keyword, CVE ID, vendor, product, severity, CVSS minimum, publication dates, KEV filter, bookmark filter, sorting, and pagination. Inspect full CVE records, bookmark items, add personal research notes, jump to **Exploit Intelligence**, **CVSS Calculator**, or **Watchlist**.
3. **Vulnerability Search:** Multi-criteria query workbench with quick threat presets (*Critical CVEs*, *Active KEV*, *High+*, *Bookmarked*) and direct CSV/JSON export.
4. **Software Assessment:** Add single software items or import JSON/CSV inventories (`examples/sample_inventory.json`). Preview normalized CPE 2.3 identifiers, evaluate against local or live NVD data, review exact 4-state verdicts (`confirmed_affected`, `potentially_affected`, `not_affected`, `insufficient_information`), inspect match rationales, and send saved sessions straight to **Reports**.
5. **Verification Lab:** Run safe, non-destructive checks after ticking explicit authorization confirmation:
   - HTTP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, cookies, `Server`/`X-Powered-By` disclosure)
   - TLS protocol, cipher strength, and X.509 certificate validity
   - Passive TCP service banner collection & fingerprinting
   - Static configuration file baseline audit (`PermitRootLogin`, `PasswordAuthentication`, `ServerTokens Full`, `DEBUG = True`, deprecated TLS)
6. **CVSS Calculator:** Official FIRST scoring for **CVSS 3.1** and **CVSS 4.0** (plus vector parser for CVSS 2.0). Click metric chips, read definitions, paste/validate vector strings, inspect subscores or CVSS 4.0 MacroVector/nomenclature, copy vector, and save calculations to history.
7. **Exploit Intelligence:** Discover official advisories, patches, GitHub Security Advisories, Exploit-DB references, and public GitHub repository metadata links by CVE ID. External PoC links are clearly labeled **unverified** and are never downloaded or executed.
8. **CISA KEV:** Dedicated catalog dashboard displaying total KEV entries, ransomware-linked vulnerabilities, and cross-referenced overlap with your saved assessments.
9. **Assessment History:** Search/filter saved sessions, review findings, update remediation status (`open`, `in_progress`, `mitigated`, `accepted_risk`, `false_positive`), attach analyst comments, delete sessions with confirmation, and launch report export.
10. **Reports:** Export executive-ready **PDF**, self-contained XSS-safe **HTML**, structured **JSON**, or formula-safe **CSV** reports with custom title, author, organization, scope, methodology, and conclusion.
11. **Watchlist:** Track CVE IDs, vendors, products, severity thresholds, or CISA KEV catalog additions and review generated alerts.
12. **Settings:** Configure API keys (session memory or `0600` `.env`), run live connectivity checks, switch themes (*Dark Navy* / *Slate High Contrast*), configure Safe Lab Mode defaults, clear API cache, and perform consistent online SQLite backup/restore & optimization.

## Keyboard Shortcuts

- `Ctrl+K` — Focus global search bar
- `Ctrl+R` — Refresh active views and counters

## CLI Quick Reference

```bash
cvehunter status
cvehunter sync --kev --recent-days 7 --limit 30
cvehunter search log4j --live
cvehunter cve CVE-2021-44228 --live
cvehunter scan --vendor apache --product log4j --version 2.14.1 --live
cvehunter cvss "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N"
cvehunter kev --ransomware --limit 20
cvehunter verify-headers http://127.0.0.1:8000 --confirm-authorized
cvehunter verify-tls 127.0.0.1 --port 443 --confirm-authorized
cvehunter history
cvehunter report 1 --format pdf --output ./assessment.pdf
cvehunter db backup ./cvehunter_backup.db
cvehunter api --host 127.0.0.1 --port 8765
```

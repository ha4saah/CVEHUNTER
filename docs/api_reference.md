# CVEHUNTER Optional Local API Reference

Start the optional localhost-only FastAPI server:

```bash
cvehunter api --host 127.0.0.1 --port 8765
```

Interactive OpenAPI documentation is available at `http://127.0.0.1:8765/docs`.

## Endpoints (`/api/v1`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/health` | Service health and real SQLite table counts |
| `GET` | `/api/v1/dashboard` | Dashboard KPI metrics, severity counts, top products, timeline |
| `GET` | `/api/v1/cves` | Search local or live NVD CVEs (`q`, `cve_id`, `vendor`, `product`, `severity`, `kev_only`, `live`, `page`, `page_size`) |
| `GET` | `/api/v1/cves/{cve_id}` | Fetch detailed CVE record (`live=true` optional) |
| `GET` | `/api/v1/kev` | Search synced CISA KEV entries |
| `POST` | `/api/v1/kev/sync` | Synchronize CISA KEV catalog from upstream |
| `POST` | `/api/v1/cvss/calculate` | Validate & score CVSS 2.0 / 3.1 / 4.0 vector string |
| `POST` | `/api/v1/assessments` | Run software version assessment against inventory list |
| `GET` | `/api/v1/assessments` | List saved assessment sessions |
| `GET` | `/api/v1/assessments/{id}` | Retrieve assessment session findings & verification evidence |
| `DELETE` | `/api/v1/assessments/{id}` | Delete assessment session |
| `POST` | `/api/v1/verify/headers` | Non-destructive HTTP security header audit (requires `confirmed_authorized: true`, HTTP 403 otherwise) |
| `POST` | `/api/v1/verify/tls` | Read-only TLS protocol, cipher, and certificate inspection (requires `confirmed_authorized: true`) |
| `GET` | `/api/v1/watchlist` | List watchlist rules |
| `POST` | `/api/v1/watchlist` | Add watchlist rule |
| `GET` | `/api/v1/notifications` | List generated alerts (`unread_only` optional) |

## Security Notes
- Default bind address is `127.0.0.1` only.
- CORS allows localhost origins only.
- Active verification endpoints strictly reject requests lacking `confirmed_authorized: true` (HTTP `403`) and enforce Safe Lab Mode unless disabled.

# CVEHUNTER Installation Guide

## Kali Linux (Recommended)

CVEHUNTER ships with a repeatable, isolated installer that **does not** run `sudo pip` and **does not** modify Kali Linux's system Python environment.

### Prerequisites
- Kali Linux (or Debian 12+ / Ubuntu 22.04+)
- Python 3.11+
- `sudo` privileges (only during install/uninstall; ordinary usage does **not** require root)

### Quick Install

```bash
chmod +x install.sh
sudo ./install.sh
```

What `install.sh` performs:
1. Detects Kali Linux / Debian.
2. Verifies Python 3.11+.
3. Installs required Qt/XCB/venv OS libraries via `apt-get`.
4. Copies application files into `/opt/cvehunter`.
5. Creates an isolated virtual environment at `/opt/cvehunter/.venv`.
6. Installs Python dependencies inside `/opt/cvehunter/.venv`.
7. Creates user-owned directories:
   - Data / SQLite DB: `~/.local/share/cvehunter/`
   - Config / `.env`: `~/.config/cvehunter/`
8. Initializes the SQLite database owned by your normal user account (never root).
9. Registers global launcher `/usr/local/bin/cvehunter` and desktop menu entry `/usr/share/applications/cvehunter.desktop`.
10. Verifies `cvehunter --version` and `cvehunter --help`.

### Launch

```bash
cvehunter           # Launch desktop GUI (or show headless status if DISPLAY is unset)
cvehunter --help    # Show all CLI commands
cvehunter --version # Print version
```

### API Keys (Optional)

Edit `~/.config/cvehunter/.env` (created with `0600` permissions) or set shell environment variables:

```bash
export NVD_API_KEY="your-free-nvd-key"      # Increases NVD limit from 5 to 50 req/30s
export GITHUB_TOKEN="your-readonly-gh-token" # Higher GitHub Advisories rate limit
```

### Uninstall

```bash
chmod +x uninstall.sh
sudo ./uninstall.sh
```

Uninstalling removes `/opt/cvehunter`, `/usr/local/bin/cvehunter`, and the desktop entry while **preserving** your database, assessment history, notes, and reports under `~/.local/share/cvehunter/` and `~/.config/cvehunter/`.

## Windows / macOS (Development)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m app.main
```

## Troubleshooting

- **Qt platform plugin `xcb` failed to load on Kali:** Ensure `libxcb-cursor0`, `libxkbcommon-x11-0`, and `libgl1` are installed (`sudo ./install.sh` installs them automatically).
- **Running over SSH without X11:** `cvehunter` automatically prints headless CLI guidance when `DISPLAY` and `WAYLAND_DISPLAY` are unset; all CLI subcommands (`search`, `scan`, `kev`, `cvss`, `report`, `api`) work headless.
- **NVD rate limit (HTTP 429 / 403):** Request a free API key at https://nvd.nist.gov/developers/request-an-api-key and set `NVD_API_KEY`.

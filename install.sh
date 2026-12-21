#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# CVEHUNTER — Kali Linux / Debian Safe Repeatable Installer
# Installs into an isolated Python virtual environment under /opt/cvehunter.
# Never runs `sudo pip` and never modifies Kali's system Python environment.
# ==============================================================================

APP_NAME="CVEHUNTER"
INSTALL_DIR="/opt/cvehunter"
VENV_DIR="${INSTALL_DIR}/.venv"
LAUNCHER_PATH="/usr/local/bin/cvehunter"
DESKTOP_FILE="/usr/share/applications/cvehunter.desktop"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Determine invoking non-root user for user-scoped data/config directories.
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    TARGET_USER="${SUDO_USER}"
    TARGET_HOME="$(getent passwd "${SUDO_USER}" | cut -d: -f6)"
else
    TARGET_USER="$(whoami)"
    TARGET_HOME="${HOME}"
fi

USER_DATA_DIR="${TARGET_HOME}/.local/share/cvehunter"
USER_CONFIG_DIR="${TARGET_HOME}/.config/cvehunter"

info()  { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()    { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
fail()  { printf '\033[1;31m[-]\033[0m %s\n' "$*" >&2; exit 1; }

if [[ "${EUID}" -ne 0 ]]; then
    fail "Please run with sudo: sudo ./install.sh"
fi

# 1. Detect Kali Linux / Debian
if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    if [[ "${ID:-}" == "kali" || "${ID_LIKE:-}" == *"kali"* ]]; then
        ok "Detected Kali Linux (${PRETTY_NAME:-kali})."
    elif [[ "${ID:-}" == "debian" || "${ID_LIKE:-}" == *"debian"* || "${ID:-}" == "ubuntu" ]]; then
        warn "Detected ${PRETTY_NAME:-Debian-based OS}. Proceeding with Debian-compatible install."
    else
        warn "OS '${PRETTY_NAME:-unknown}' is not Kali Linux. System package names may differ."
    fi
else
    warn "/etc/os-release not found; proceeding cautiously."
fi

# 2. Check Python version >= 3.11
if ! command -v python3 >/dev/null 2>&1; then
    info "python3 not found; attempting to install..."
    apt-get update -y
    apt-get install -y python3 python3-venv python3-pip
fi

PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
PY_OK="$(python3 -c 'import sys; print(1 if sys.version_info >= (3, 11) else 0)')"
if [[ "${PY_OK}" -ne 1 ]]; then
    fail "Python 3.11+ is required (found Python ${PY_VER})."
fi
ok "Python ${PY_VER} verified."

# 3. Install required OS / Qt runtime packages (Kali / Debian)
if command -v apt-get >/dev/null 2>&1; then
    info "Installing required system libraries (Qt/XCB/venv)..."
    DEBIAN_FRONTEND=noninteractive apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3-venv \
        python3-pip \
        ca-certificates \
        libgl1 \
        libegl1 \
        libxkbcommon-x11-0 \
        libxcb-cursor0 \
        libxcb-icccm4 \
        libxcb-image0 \
        libxcb-keysyms1 \
        libxcb-randr0 \
        libxcb-render-util0 \
        libxcb-shape0 \
        libxcb-xinerama0 \
        libxcb-xfixes0 \
        libdbus-1-3 \
        libfontconfig1 \
        libnss3 \
        libpulse0 \
        fonts-dejavu-core
    ok "System dependencies installed."
else
    warn "apt-get not available; ensure Qt6/XCB libraries and python3-venv are installed manually."
fi

# 4. Copy application source into /opt/cvehunter (preserving existing venv if repeatable reinstall)
info "Deploying ${APP_NAME} to ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}"
for item in app config.yaml requirements.txt pyproject.toml README.md LICENSE .env.example examples; do
    if [[ -e "${SCRIPT_DIR}/${item}" ]]; then
        rm -rf "${INSTALL_DIR:?}/${item}"
        cp -a "${SCRIPT_DIR}/${item}" "${INSTALL_DIR}/"
    fi
done

# 5. Create isolated Python virtual environment (NO sudo pip!)
if [[ ! -d "${VENV_DIR}" ]]; then
    info "Creating isolated virtual environment at ${VENV_DIR}..."
    python3 -m venv "${VENV_DIR}"
else
    info "Reusing existing virtual environment at ${VENV_DIR}..."
fi

info "Installing Python dependencies inside isolated venv..."
"${VENV_DIR}/bin/python" -m pip install --upgrade pip wheel setuptools
"${VENV_DIR}/bin/pip" install -r "${INSTALL_DIR}/requirements.txt"
"${VENV_DIR}/bin/pip" install --no-build-isolation -e "${INSTALL_DIR}"
ok "Dependencies installed inside ${VENV_DIR}."

# 6. Create user configuration & data directories (owned by invoking user)
info "Preparing user data and configuration directories..."
mkdir -p "${USER_DATA_DIR}/logs" "${USER_DATA_DIR}/backups" "${USER_DATA_DIR}/exports" "${USER_CONFIG_DIR}"
if [[ ! -f "${USER_CONFIG_DIR}/config.yaml" ]]; then
    cp "${INSTALL_DIR}/config.yaml" "${USER_CONFIG_DIR}/config.yaml"
fi
if [[ ! -f "${USER_CONFIG_DIR}/.env" && -f "${INSTALL_DIR}/.env.example" ]]; then
    cp "${INSTALL_DIR}/.env.example" "${USER_CONFIG_DIR}/.env"
    chmod 0600 "${USER_CONFIG_DIR}/.env"
fi
chown -R "${TARGET_USER}:${TARGET_USER}" "${USER_DATA_DIR}" "${USER_CONFIG_DIR}"

# 7. Initialize SQLite database as target user (never root-owned!)
info "Initializing SQLite database for user '${TARGET_USER}'..."
if [[ "${TARGET_USER}" != "root" ]]; then
    su - "${TARGET_USER}" -c "CVEHUNTER_HOME='${USER_DATA_DIR}' '${VENV_DIR}/bin/python' -c 'from app.core.engine import CVEHunterEngine; e = CVEHunterEngine(); print(e.db.stats()); e.close()'" >/dev/null
else
    CVEHUNTER_HOME="${USER_DATA_DIR}" "${VENV_DIR}/bin/python" -c "from app.core.engine import CVEHunterEngine; e = CVEHunterEngine(); e.close()" >/dev/null
fi
ok "Database initialized at ${USER_DATA_DIR}/cvehunter.db."

# 8. Register global launcher /usr/local/bin/cvehunter
info "Registering global command at ${LAUNCHER_PATH}..."
cat > "${LAUNCHER_PATH}" <<'EOF'
#!/usr/bin/env bash
exec /opt/cvehunter/.venv/bin/cvehunter "$@"
EOF
chmod 0755 "${LAUNCHER_PATH}"

# 9. Register desktop menu entry
mkdir -p "$(dirname "${DESKTOP_FILE}")"
cat > "${DESKTOP_FILE}" <<EOF
[Desktop Entry]
Name=CVEHUNTER
Comment=Vulnerability Intelligence & Assessment Framework
Exec=/usr/local/bin/cvehunter gui
Terminal=false
Type=Application
Categories=Security;System;Utility;
EOF
chmod 0644 "${DESKTOP_FILE}"

# 10. Verify installation
info "Verifying installation..."
VER_OUT="$("${LAUNCHER_PATH}" --version)"
HELP_CHECK="$("${LAUNCHER_PATH}" --help | head -n 5)"
if [[ -z "${VER_OUT}" || -z "${HELP_CHECK}" ]]; then
    fail "Verification failed: launcher did not return expected output."
fi

ok "${VER_OUT}"
ok "Installation complete!"
echo ""
echo "  Launch desktop UI :  cvehunter"
echo "  CLI help          :  cvehunter --help"
echo "  Test APIs         :  cvehunter status"
echo "  Sync CISA KEV     :  cvehunter sync --kev"
echo "  Run assessment    :  cvehunter scan --product log4j --version 2.14.1 --live"
echo "  API config (.env) :  ${USER_CONFIG_DIR}/.env"
echo "  Database path     :  ${USER_DATA_DIR}/cvehunter.db"
echo ""
echo "  Note: Run CVEHUNTER as your normal user (root is NOT required)."

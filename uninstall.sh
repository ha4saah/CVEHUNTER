#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# CVEHUNTER — Safe Uninstaller
# Removes the application, isolated virtualenv, launcher, and desktop entry.
# Explicitly PRESERVES user assessment data, database, notes, and reports.
# ==============================================================================

INSTALL_DIR="/opt/cvehunter"
LAUNCHER_PATH="/usr/local/bin/cvehunter"
DESKTOP_FILE="/usr/share/applications/cvehunter.desktop"

if [[ "${EUID}" -ne 0 ]]; then
    echo "[-] Please run with sudo: sudo ./uninstall.sh" >&2
    exit 1
fi

echo "[*] Removing ${LAUNCHER_PATH}..."
rm -f "${LAUNCHER_PATH}"

echo "[*] Removing ${DESKTOP_FILE}..."
rm -f "${DESKTOP_FILE}"

if [[ -d "${INSTALL_DIR}" ]]; then
    echo "[*] Removing application directory ${INSTALL_DIR}..."
    rm -rf "${INSTALL_DIR}"
fi

echo "[+] CVEHUNTER has been uninstalled."
echo "[!] Your assessment database, reports, notes, and config were PRESERVED:"
echo "      Data   : ~/.local/share/cvehunter/"
echo "      Config : ~/.config/cvehunter/"
echo "    Delete them manually only if you no longer need your assessment records."

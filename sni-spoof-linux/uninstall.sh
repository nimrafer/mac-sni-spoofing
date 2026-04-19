#!/usr/bin/env bash
# ============================================================
#  SNI-Spoofing Linux — Uninstall script
#
#  Usage:
#    sudo bash uninstall.sh
#
#  What it does:
#    1. Stops and disables the systemd service
#    2. Removes the service file
#    3. Optionally removes the project directory
# ============================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "[ERROR] This script must be run as root (sudo bash uninstall.sh)"
  exit 1
fi

SERVICE_NAME="sni-spoof"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[*] Stopping ${SERVICE_NAME}..."
systemctl stop "${SERVICE_NAME}" 2>/dev/null || true

echo "[*] Disabling ${SERVICE_NAME}..."
systemctl disable "${SERVICE_NAME}" 2>/dev/null || true

if [[ -f "${SERVICE_FILE}" ]]; then
  echo "[*] Removing service file: ${SERVICE_FILE}"
  rm -f "${SERVICE_FILE}"
  systemctl daemon-reload
fi

echo ""
echo "[OK] Service removed."
echo ""

read -rp "Remove project directory (${SCRIPT_DIR})? [y/N] " answer
if [[ "${answer,,}" == "y" ]]; then
  rm -rf "${SCRIPT_DIR}"
  echo "[OK] Project directory removed."
else
  echo "[OK] Project directory kept at: ${SCRIPT_DIR}"
fi

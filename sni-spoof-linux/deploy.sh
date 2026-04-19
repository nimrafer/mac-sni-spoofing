#!/usr/bin/env bash
# ============================================================
#  SNI-Spoofing Linux — One-command deploy script
#
#  Usage:
#    sudo bash deploy.sh
#
#  What it does:
#    1. Installs system packages (python3, python3-venv, pip)
#    2. Creates a Python virtualenv and installs dependencies
#    3. Creates and enables a systemd service (sni-spoof.service)
#    4. Starts the service and shows its status
# ============================================================
set -euo pipefail

# ── Must be root ──────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
  echo "[ERROR] This script must be run as root (sudo bash deploy.sh)"
  exit 1
fi

# ── Resolve project directory ─────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
echo "[*] Project directory: ${SCRIPT_DIR}"

# ── Install system dependencies ───────────────────────────────
echo "[*] Installing system dependencies..."
if command -v apt-get &>/dev/null; then
  apt-get update -qq
  apt-get install -y -qq python3 python3-venv python3-pip
elif command -v dnf &>/dev/null; then
  dnf install -y python3 python3-pip
elif command -v yum &>/dev/null; then
  yum install -y python3 python3-pip
elif command -v pacman &>/dev/null; then
  pacman -Sy --noconfirm python python-pip
else
  echo "[WARN] Unknown package manager — skipping system package install."
  echo "       Make sure python3, python3-venv, and pip are available."
fi

# ── Create virtualenv ─────────────────────────────────────────
VENV_DIR="${SCRIPT_DIR}/.venv"
if [[ ! -d "${VENV_DIR}" ]]; then
  echo "[*] Creating Python virtual environment..."
  python3 -m venv "${VENV_DIR}"
fi

echo "[*] Installing Python dependencies..."
"${VENV_DIR}/bin/pip" install --upgrade pip -q
"${VENV_DIR}/bin/pip" install -r "${SCRIPT_DIR}/requirements.txt" -q

# ── Create systemd service ────────────────────────────────────
SERVICE_NAME="sni-spoof"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

echo "[*] Creating systemd service: ${SERVICE_NAME}"
cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=SNI-Spoofing Proxy Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${SCRIPT_DIR}
ExecStart=${VENV_DIR}/bin/python ${SCRIPT_DIR}/main.py
Restart=always
RestartSec=3
StandardOutput=journal
StandardError=journal
# Run as root (required for raw packet sniffing)
User=root

# Hardening
NoNewPrivileges=false
ProtectSystem=false

[Install]
WantedBy=multi-user.target
EOF

# ── Enable and start ──────────────────────────────────────────
echo "[*] Reloading systemd daemon..."
systemctl daemon-reload

echo "[*] Enabling ${SERVICE_NAME} to start on boot..."
systemctl enable "${SERVICE_NAME}"

echo "[*] Starting ${SERVICE_NAME}..."
systemctl restart "${SERVICE_NAME}"

# ── Show status ───────────────────────────────────────────────
sleep 1
echo ""
echo "============================================"
echo "  Deployment complete!"
echo "============================================"
echo ""
systemctl status "${SERVICE_NAME}" --no-pager || true
echo ""
echo "Useful commands:"
echo "  systemctl status  ${SERVICE_NAME}    # Check status"
echo "  systemctl restart ${SERVICE_NAME}    # Restart"
echo "  systemctl stop    ${SERVICE_NAME}    # Stop"
echo "  journalctl -u     ${SERVICE_NAME} -f # Follow logs"
echo ""
echo "Config file: ${SCRIPT_DIR}/config.json"
echo "Edit the config and restart the service to apply changes."

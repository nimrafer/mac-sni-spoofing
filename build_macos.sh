#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [[ ! -d .venv ]]; then
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install -U pip
pip install -r requirements.txt pyinstaller

pyinstaller --onefile --name sni-spoof-mac main.py
cp config.json dist/config.json

echo "Build complete: dist/sni-spoof-mac"
echo "Run with sudo: sudo ./dist/sni-spoof-mac"

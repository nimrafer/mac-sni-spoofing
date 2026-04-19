#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [[ ! -d .venv ]]; then
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install -U pip >/dev/null
pip install -r requirements.txt >/dev/null

exec sudo .venv/bin/python main.py

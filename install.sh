#!/usr/bin/env bash
# BugStrike one-command install (Kali): bash install.sh
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv venv 2>/dev/null || true
./venv/bin/pip install -q -r requirements.txt
[ -f .env ] || cp .env.example .env
bash install-cli.sh
echo "Ab: bugstrike setup   phir   bugstrike up"

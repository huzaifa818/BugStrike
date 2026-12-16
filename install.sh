#!/usr/bin/env bash
# BugStrike one-command install (Kali): bash install.sh
set -euo pipefail
cd "$(dirname "$0")"
[ -x venv/bin/python ] || python3 -m venv venv
./venv/bin/pip install -q -r requirements.txt
[ -f .env ] || cp .env.example .env
bash install-cli.sh
echo "Ab: bugstrike setup   phir   bugstrike up"

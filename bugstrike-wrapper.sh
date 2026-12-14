#!/usr/bin/env bash
# BugStrike system wrapper: `sudo bugstrike up` full permission mode.
# Sudo mein HOME=/root ho jata hai; asal user ka home/config preserve karo.
PROJECT_DIR="/path/to/BugStrike"
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  export BUGSTRIKE_USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  export HOME="$BUGSTRIKE_USER_HOME"
  export BUGSTRIKE_PRIVILEGED=1
fi
USER_HOME="${BUGSTRIKE_USER_HOME:-$HOME}"
export PATH="$USER_HOME/go/bin:$USER_HOME/.local/bin:$USER_HOME/.npm-global/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
exec "$PROJECT_DIR/venv/bin/python" "$PROJECT_DIR/cli.py" "$@"

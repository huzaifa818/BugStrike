#!/usr/bin/env bash
# BugStrike command install:
#   bash install-cli.sh          -> ~/.local/bin/bugstrike (normal mode)
#   sudo bash install-cli.sh     -> /usr/bin/bugstrike (sudo bugstrike up)
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Wrapper mein project path is machine ke hisab se likho
sed "s|^PROJECT_DIR=.*|PROJECT_DIR=\"$PROJECT_DIR\"|" "$PROJECT_DIR/bugstrike-wrapper.sh" > /tmp/bugstrike-wrapper.$$
if [ "$(id -u)" = "0" ]; then
  install -m 0755 /tmp/bugstrike-wrapper.$$ /usr/bin/bugstrike
  echo "Installed system-wide: /usr/bin/bugstrike"
  echo "Ab chalao: sudo bugstrike up   (full permission)"
  echo "Band karna: sudo bugstrike down"
else
  BIN_DIR="$HOME/.local/bin"; mkdir -p "$BIN_DIR"
  install -m 0755 /tmp/bugstrike-wrapper.$$ "$BIN_DIR/bugstrike"
  echo "Installed: $BIN_DIR/bugstrike"
  echo "Full permission (sudo) mode ke liye ek dafa ye chalao:"
  echo "  sudo bash $PROJECT_DIR/install-cli.sh"
  echo "Phir: sudo bugstrike up"
  case ":$PATH:" in *":$BIN_DIR:"*) ;; *)
    LINE='export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.npm-global/bin:$PATH"'
    for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
      [ -f "$rc" ] && ! grep -qxF "$LINE" "$rc" && printf '\n# BugStrike CLI\n%s\n' "$LINE" >> "$rc" || true
    done
    echo "Naya terminal kholo taake PATH lag jaye." ;;
  esac
fi
rm -f /tmp/bugstrike-wrapper.$$

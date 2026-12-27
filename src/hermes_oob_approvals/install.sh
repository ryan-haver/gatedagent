#!/usr/bin/env bash
# Install hermes-oob-approvals read-only into a Hermes plugins directory.
# Security note: When running as root, install ONLY into a root-owned host directory
# mounted read-only (:ro) into the agent container (never into an agent-writable tree).
# Usage: ./install.sh [/var/lib/hermes/plugins-admin]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_TARGET_ROOT="${HERMES_HOME:-$HOME/.hermes}/plugins"
if [ -d "/var/lib/hermes/plugins-admin" ]; then
  DEFAULT_TARGET_ROOT="/var/lib/hermes/plugins-admin"
fi
TARGET_ROOT="${1:-$DEFAULT_TARGET_ROOT}"
DEST="${TARGET_ROOT%/}/hermes-oob-approvals"

if [ -L "$TARGET_ROOT" ] || [ -L "$DEST" ]; then
  echo "ERROR: Refusing symlinked plugin destination: $DEST" >&2
  exit 1
fi

if [ "$(id -u)" -eq 0 ]; then
  install -d -m 0555 -o root -g root "$DEST"
  install -m 0444 -o root -g root "$SCRIPT_DIR/plugin.yaml" "$DEST/plugin.yaml"
  install -m 0444 -o root -g root "$SCRIPT_DIR/__init__.py" "$DEST/__init__.py"
  install -m 0444 -o root -g root "$SCRIPT_DIR/client.py" "$DEST/client.py"
else
  mkdir -p "$DEST"
  install -m 0444 "$SCRIPT_DIR/plugin.yaml" "$DEST/plugin.yaml"
  install -m 0444 "$SCRIPT_DIR/__init__.py" "$DEST/__init__.py"
  install -m 0444 "$SCRIPT_DIR/client.py" "$DEST/client.py"
fi

echo "Installed hermes-oob-approvals (read-only) to $DEST"
echo "Enable it in your Hermes config.yaml under plugins.enabled: [hermes-oob-approvals]"

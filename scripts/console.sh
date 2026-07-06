#!/usr/bin/env bash
# One-command launch of the RAMPART console (build the React UI, then serve it).
#   bash scripts/console.sh
# Env (config over code): RAMPART_CONSOLE_HOST / RAMPART_CONSOLE_PORT.
set -e
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WEB="$REPO/console/web"

if command -v npm >/dev/null 2>&1; then
  echo "[console] building the React UI (Vite) ..."
  ( cd "$WEB" && { [ -d node_modules ] || npm ci --no-audit --no-fund; } && npm run build >/dev/null )
  echo "[console] UI built -> console/web/dist"
else
  echo "[console] npm introuvable — l'UI buildée (dist) ou la page CDN de secours sera servie."
fi

echo "[console] http://${RAMPART_CONSOLE_HOST:-127.0.0.1}:${RAMPART_CONSOLE_PORT:-8800}"
exec python -m console.app

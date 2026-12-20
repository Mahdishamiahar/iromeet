#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
export PORT="${PORT:-3000}"
export SPA_FALLBACK=0
exec node static-server.mjs site

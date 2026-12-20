#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if ss -tln 2>/dev/null | grep -q ':7788 '; then
  echo "codemap-api já ativo em http://127.0.0.1:7788"
  exit 0
fi
nohup python3 "$DIR/server.py" >"$DIR/codemap.log" 2>&1 &
echo "codemap-api iniciado em http://127.0.0.1:7788"

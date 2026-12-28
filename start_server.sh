#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export HOST="${HOST:-0.0.0.0}"
export PORT="${PORT:-8765}"
export SAFENEST_DB="${SAFENEST_DB:-$(pwd)/safenest.db}"

if [ -f server.pid ] && kill -0 "$(cat server.pid)" 2>/dev/null; then
  echo "SafeNest server already running (PID $(cat server.pid))"
  exit 0
fi

nohup python3 safenest_server.py > server.log 2>&1 &
echo $! > server.pid
sleep 1
echo "SafeNest server started on http://${HOST}:${PORT} (PID $(cat server.pid))"

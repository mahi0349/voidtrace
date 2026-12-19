#!/usr/bin/env bash
# One-command launcher for VoidTrace / SentinelX (Linux/macOS)
# Pass "demo" to open http://localhost:5173/?demo=1 (auto-starts mixed scenario).
set -euo pipefail
cd "$(dirname "$0")"

./run_backend.sh &
BACKEND_PID=$!

./run_frontend.sh &
FRONTEND_PID=$!

cleanup() {
  echo ""
  echo "Stopping VoidTrace..."
  kill "$BACKEND_PID" "$FRONTEND_PID" 2>/dev/null || true
}
trap cleanup INT TERM EXIT

URL="http://localhost:5173"
if [[ "${1:-}" == "demo" ]]; then
  URL="http://localhost:5173/?demo=1"
fi

echo "VoidTrace starting..."
echo "  Backend : http://localhost:8000 (docs: /docs)"
echo "  Frontend: $URL"
echo "Press Ctrl+C to stop both services."

wait

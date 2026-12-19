#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/backend"

if [ ! -x ".venv/bin/python" ]; then
  echo "[VoidTrace] Creating Python virtual environment..."
  python3 -m venv .venv
fi

echo "[VoidTrace] Starting FastAPI backend on http://localhost:8000 ..."
exec .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/frontend"

if [ ! -d "node_modules" ]; then
  echo "[VoidTrace] Installing frontend packages..."
  npm install
fi

echo "[VoidTrace] Starting Vite frontend on http://localhost:5173 ..."
exec npm run dev

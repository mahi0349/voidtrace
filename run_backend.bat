@echo off
setlocal
cd /d "%~dp0backend"

if not exist ".venv\Scripts\python.exe" (
    echo [VoidTrace] Creating Python virtual environment...
    python -m venv .venv
)

echo [VoidTrace] Starting FastAPI backend on http://localhost:8000 ...
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

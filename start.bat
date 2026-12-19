@echo off
REM One-command launcher for VoidTrace / SentinelX (Windows)
REM Pass "demo" as the first argument to auto-open ?demo=1 and start the mixed demo.
setlocal
cd /d "%~dp0"

echo Starting VoidTrace backend on http://localhost:8000 ...
start "VoidTrace Backend" cmd /k ".\run_backend.bat"

timeout /t 2 /nobreak >nul

echo Starting VoidTrace frontend on http://localhost:5173 ...
start "VoidTrace Frontend" cmd /k ".\run_frontend.bat"

timeout /t 3 /nobreak >nul

if /I "%~1"=="demo" (
  echo Opening http://localhost:5173/?demo=1 (auto-starts mixed demo)
  start "" "http://localhost:5173/?demo=1"
) else (
  echo Opening http://localhost:5173
  start "" "http://localhost:5173"
)

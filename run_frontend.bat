@echo off
setlocal
cd /d "%~dp0frontend"

if not exist "node_modules" (
    echo [VoidTrace] Installing frontend packages...
    call npm install
)

echo [VoidTrace] Starting Vite frontend on http://localhost:5173 ...
call npm run dev

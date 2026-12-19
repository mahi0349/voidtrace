# VoidTrace

AI-assisted **Network Intrusion Detection & Threat Analysis** web platform built for a 3-hour college hackathon (Problem Statement 9: *"Design a System for Intrusion Detection"*).

> **Safety Notice:** All traffic in VoidTrace is 100% **simulated and local**. No real network scanning, packet sniffing, exploit execution, or firewall modification is performed. IP "blocking" is simulated via a local SQLite blocklist table.

## Status
- **Phase 0 (Scaffold):** Complete — FastAPI backend with SQLite schema + stub routers, React (Vite + Tailwind + Chart.js) frontend with API client & auto-reconnecting WebSocket hook.
- **Phase 1 (Event Pipeline + Simulator):** Complete — async generator traffic simulator (`normal`, `brute_force`, `port_scan`, `dos_flood`, `data_exfil`, `web_attack`, `mixed`), SQLite persistence, blocklist check before detection hook, live `/ws/stream` broadcaster, `/api/events`, `/api/stats`, and `scripts/ws_listen.py`.

## Repository Layout
```
voidtrace/
  backend/
    requirements.txt
    app/
      main.py             # FastAPI app, CORS, /ws/stream, router mounting
      models.py           # Pydantic schemas (Event, Alert, Stats, etc.)
      db.py               # SQLite setup (events, alerts, blocklist)
      simulator.py        # Async synthetic traffic generator & pipeline
      stream.py           # WebSocket ConnectionManager broadcaster
      explain.py          # Alert explanations (stub)
      response.py         # Simulated containment (stub)
      mitre.py            # MITRE ATT&CK lookup (stub)
      detection/          # rules.py, anomaly.py, scoring.py + process_event stub
      routers/            # REST endpoints matching API contract
  scripts/
    ws_listen.py          # CLI listener to verify /ws/stream
  frontend/
    src/
      api.js              # REST API client (one function per endpoint)
      useStream.js        # Auto-reconnecting WebSocket hook
      App.jsx             # Placeholder health status page
  data/                   # Local SQLite database (created on startup)
  README.md
  CREDITS.md
  AGENTS.md
  run_backend.{bat,sh}
  run_frontend.{bat,sh}
```

## Quick Start

### 1. Environment (Optional)
Copy `.env.example` to `.env` if you want to configure `GEMINI_API_KEY` or custom paths/origins.

### 2. Backend (port 8000)
- **Windows:** `.\run_backend.bat`
- **Linux/macOS:** `chmod +x run_backend.sh && ./run_backend.sh`

Interactive API docs: `http://localhost:8000/docs`

### 3. Frontend (port 5173)
- **Windows:** `.\run_frontend.bat`
- **Linux/macOS:** `chmod +x run_frontend.sh && ./run_frontend.sh`

Open `http://localhost:5173` — it should display **Backend: OK**.

## API Contract
- `GET /api/health`
- `POST /api/simulate/start`
- `POST /api/simulate/stop`
- `GET /api/simulate/status`
- `GET /api/events?limit=100`
- `GET /api/alerts?severity=&status=&limit=`
- `GET /api/alerts/{id}`
- `POST /api/alerts/{id}/block`
- `POST /api/alerts/{id}/resolve`
- `GET /api/blocklist`
- `DELETE /api/blocklist/{ip}`
- `GET /api/stats`
- `WS /ws/stream`

## Future Scalability Notes
- Storage layer is isolated in `backend/app/db.py` for a clean swap from SQLite to PostgreSQL.
- Event ingestion and detection modules are separated to support multi-sensor and multi-tenant extensions.

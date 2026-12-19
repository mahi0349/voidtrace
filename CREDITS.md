# Credits, Open-Source Libraries & AI Assistance

VoidTrace / SentinelX uses only open-source libraries, public taxonomies, optional free-tier APIs, and 100% synthetic local data.

## Backend (Python)
- **FastAPI** — Web framework & OpenAPI validation (MIT License) — https://fastapi.tiangolo.com
- **Uvicorn** — ASGI server with WebSocket support via `websockets` / `httptools` (BSD-3-Clause) — https://www.uvicorn.org
- **Pydantic** — Request/response schema validation (MIT License) — https://docs.pydantic.dev
- **python-dotenv** — Environment variable loading from `.env` (BSD-3-Clause) — https://github.com/theskumar/python-dotenv
- **sqlite3 / urllib / ipaddress** — Python standard library modules (PSF License)
- **scikit-learn** — `IsolationForest` anomaly detection & `StandardScaler` (BSD-3-Clause) — https://scikit-learn.org
- **NumPy** — Numerical arrays & feature vector computation (BSD-3-Clause) — https://numpy.org
- **pandas** — Tabular analytics support (BSD-3-Clause) — https://pandas.pydata.org

## Frontend (JavaScript / React)
- **React & React DOM** — Component UI library (MIT License) — https://react.dev
- **Vite** — Fast dev server and production bundler (MIT License) — https://vite.dev
- **Tailwind CSS & `@tailwindcss/vite`** — Utility-first CSS framework (MIT License) — https://tailwindcss.com
- **Chart.js** — Real-time charting library (MIT License) — https://www.chartjs.org
- **react-chartjs-2** — React wrapper for Chart.js (MIT License) — https://react-chartjs-2.js.org

## Standards, Taxonomies & Optional APIs
- **MITRE ATT&CK® Enterprise Matrix** — Tactic & technique IDs (`T1110`, `T1046`, `T1498`, `T1048`, `T1190`) — https://attack.mitre.org
- **RFC 1918 & RFC 5737** — Private & documentation/TEST-NET IPv4 address ranges used for safe simulation.
- **Google Gemini API (Optional)** — Used only when `GEMINI_API_KEY` is configured to improve phrasing of structured, synthetic alert summaries with a 3s timeout and deterministic fallback.

## Datasets
- **No external or personal datasets used.** All traffic events are generated locally by `backend/app/simulator.py`.

## AI Assistant Attribution
- **Antigravity (Google DeepMind)** — Assisted with phased scaffolding, code generation, security hardening review, evaluation scripting, and documentation drafting under team review and direction.

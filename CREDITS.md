# Credits & Open-Source Libraries

VoidTrace uses only open-source tools, free APIs, and synthetic data.

## Backend (Python)
- **FastAPI** — Web framework & OpenAPI docs (MIT License) — https://fastapi.tiangolo.com
- **Uvicorn** — ASGI server with WebSocket support via `websockets` / `httptools` (BSD-3-Clause) — https://www.uvicorn.org
- **Pydantic** — Data validation & schema models (MIT License) — https://docs.pydantic.dev
- **python-dotenv** — Environment variable loading from `.env` (BSD-3-Clause) — https://github.com/theskumar/python-dotenv
- **sqlite3** — Python standard library embedded database (PSF License)
- **scikit-learn** — IsolationForest anomaly detection & preprocessing (BSD-3-Clause) — https://scikit-learn.org
- **NumPy** — Numerical arrays & feature vector computation (BSD-3-Clause) — https://numpy.org
- **pandas** — Tabular data support (BSD-3-Clause) — https://pandas.pydata.org

*(Planned for later phases: optional Google Gemini API.)*

## Frontend (JavaScript / React)
- **React & React DOM** — UI library (MIT License) — https://react.dev
- **Vite** — Build tool and dev server (MIT License) — https://vite.dev
- **Tailwind CSS & `@tailwindcss/vite`** — Utility-first CSS framework (MIT License) — https://tailwindcss.com
- **Chart.js** — Charting library (MIT License) — https://www.chartjs.org
- **react-chartjs-2** — React wrapper for Chart.js (MIT License) — https://react-chartjs-2.js.org

## Datasets & External Sources
- **MITRE ATT&CK® Enterprise Matrix** — Tactic & technique IDs (T1110, T1046, T1498, T1048, T1190) used for alert classification — https://attack.mitre.org
- All network/auth events are locally generated synthetic data (no real network traffic or personal data).

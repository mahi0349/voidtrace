# VoidTrace

**AI-Assisted Network Intrusion Detection & Threat Analysis Platform**  
Built for Problem Statement 9: *"Design a System for Intrusion Detection"*.

> **Safety Statement:** All traffic in VoidTrace is **100% simulated and local**. No real network scanning, packet sniffing, exploit code, or OS firewall modifications are ever performed. On startup, the backend asserts that every simulated IP belongs strictly to RFC 1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) or RFC 5737 documentation/TEST-NET (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) ranges. IP "blocking" is simulated inside a local SQLite database table.

---

## Problem Statement
Small organizations and college IT teams face brute-force logins, port scans, DoS floods, web exploitation attempts, and data exfiltration — yet enterprise SIEM/SOC platforms are expensive, opaque, and noisy. Teams need an **explainable, lightweight, safe-to-test intrusion detection console** that combines deterministic rules with anomaly detection, maps threats to MITRE ATT&CK, and guides rapid incident response.

## Architecture

```mermaid
flowchart LR
    Sim["Traffic Simulator (RFC 1918 / TEST-NET)"] --> BL{"Simulated Blocklist Check"}
    BL -- "Blocked" --> DB[("SQLite (events, alerts, blocklist, audit_log)")]
    BL -- "Allowed" --> Engine["Hybrid Detection Engine"]
    Engine --> Rules["Stateful Rules (sliding windows)"]
    Engine --> ML["IsolationForest (10s window)"]
    Rules --> Score["Risk Scorer (0-100) + MITRE"]
    ML --> Score
    Score --> Explain["Explainable AI (Template / Optional Gemini)"]
    Explain --> Resp["Playbook + Optional Auto-Block"]
    Resp --> DB
    DB --> API["FastAPI REST + WebSocket /ws/stream"]
    API --> UI["VoidTrace React SOC Dashboard (Vite + Tailwind + Chart.js)"]
```

## Key Features
- **Hybrid Detection Engine**: Stateful sliding-window rules + `IsolationForest` behavioral anomaly detection.
- **Explainable Risk Scoring (0–100)**: Transparent 4-part score breakdown (`rule`, `anomaly`, `repetition`, `target_asset`) mapped to `low` / `medium` / `high` / `critical`.
- **MITRE ATT&CK Mapping**: Every alert links to a real tactic and technique ID (`T1110`, `T1046`, `T1498`, `T1048`, `T1190`).
- **Evidence-Grounded Explanations**: Structured 5-section analyst brief (*What happened*, *Why it is suspicious*, *Likely attacker intent*, *Impact if ignored*, *Confidence*). Works 100% offline with deterministic templates; optional Gemini enhancement (3s timeout, cached, strict anti-hallucination prompt).
- **Simulated Incident Response & Audit Log**: Priority-ordered playbooks (`P1`/`P2`/`P3`), one-click **Block IP (simulated)**, optional **Auto-Block Critical** toggle (default OFF), **Unblock**, **Mark resolved**, and immutable **Audit Log** tab.
- **Live SOC Dashboard**: Deep-navy/cyan console with 5 real-time Chart.js visualizations, batched WebSocket rendering, pause/resume event feed, alert detail drawer, one-click **Run Demo** (`?demo=1` auto-start), and **Reset Demo** (`/api/reset`).
- **Hardened Controls**: Strict Pydantic validation, IP format validation, per-client control-endpoint rate limiting (HTTP 429), restricted CORS methods/headers, payload sanitization, bounded in-memory sliding windows, DB indices, and graceful WebSocket shutdown.

## Detection Methods & Thresholds
All rule thresholds live in one configurable dict (`RULE_CONFIG`) in [backend/app/detection/rules.py](backend/app/detection/rules.py). **Detection never reads `sim_label`** (ground truth is strictly for `scripts/evaluate.py`).

| Attack Type | Method | Default Rule / Window |
| :--- | :--- | :--- |
| Brute Force | Stateful rule + ML | `>= 5` failed logins from one IP in `60s` (+bonus if followed by success) |
| Port Scan | Stateful rule + ML | `>= 10` distinct `dst_port`s from one IP in `30s` |
| DoS / Flood | Stateful rule + ML | `>= 100` reqs/IP or `>= 300` reqs/dst host in `10s` |
| Data Exfiltration | Statistical rule + ML | Internal → external `bytes_out >= 150 KB` or `z-score >= 3.0` |
| Web Attack | Regex signatures + ML | SQLi, XSS, Path Traversal, Command Injection on `payload_snippet` |
| Novel Outlier | Unsupervised ML | `IsolationForest` trained on 800 normal 10s windows (`score >= 0.85`) |

## Risk Score Formula
```text
risk_score = clamp(
    rule_points       (0..50, deterministic rule severity)
  + anomaly_points    (0..25, IsolationForest score * 25)
  + repetition_points (0..15, prior alerts from same source IP)
  + target_points     (0..10, asset criticality: DB=10, SSH=8, API=7, Web/DNS=6)
, 0, 100)
```
Severity bands: **0–39** `low` · **40–69** `medium` · **70–89** `high` · **90–100** `critical`.

## MITRE ATT&CK Mapping
| Attack Type | Tactic | Technique ID | Technique Name |
| :--- | :--- | :--- | :--- |
| `brute_force` | Credential Access | `T1110` | Brute Force |
| `port_scan` | Discovery | `T1046` | Network Service Discovery |
| `dos_flood` | Impact | `T1498` | Network Denial of Service |
| `data_exfil` | Exfiltration | `T1048` | Exfiltration Over Alternative Protocol |
| `web_attack` | Initial Access | `T1190` | Exploit Public-Facing Application |
| `anomaly` | Discovery | `T1046` | Anomalous Network Behavior |

## Evaluation Results (`scripts/evaluate.py`)
Run headlessly across **5 random seeds** and **9 scenarios** (`sim_label` used strictly as ground truth):

```text
IsolationForest trained on 800 normal windows (mean=0.111, min=-0.0687, max=0.1888)

Scenario       Seeds AvgAlerts     Prec   Recall       F1  AvgLat(s)  MaxRisk
-----------------------------------------------------------------------------
normal             5       0.2    80.0%      N/A      N/A          -       45
brute_force        5       1.2   100.0%   100.0%   100.0%      3.20s       84
port_scan          5       2.2   100.0%   100.0%   100.0%      2.70s       70
dos_flood          5       2.2   100.0%   100.0%   100.0%      4.95s       89
data_exfil         5       1.2   100.0%   100.0%   100.0%      0.00s       68
web_attack         5       1.2   100.0%   100.0%   100.0%      0.00s       73
web_encoded        5       1.2   100.0%   100.0%   100.0%      0.00s       72
slow_exfil         5       1.2   100.0%   100.0%   100.0%      0.00s       68
mixed              5       4.2   100.0%   100.0%   100.0%      0.54s       85
-----------------------------------------------------------------------------
MACRO AVG          5             100.0%   100.0%   100.0%
```

## Quick Start

### One-Command Launch
- **Windows:** `.\start.bat` (or `.\start.bat demo` to auto-open `?demo=1` and launch the mixed demo)
- **Linux/macOS:** `chmod +x start.sh && ./start.sh` (or `./start.sh demo`)

### Manual Launch
1. **Optional env:** Copy `.env.example` to `.env` and optionally set `GEMINI_API_KEY`.
2. **Backend (port 8000):** `.\run_backend.bat` (or `./run_backend.sh`) — API docs at `http://localhost:8000/docs`.
3. **Frontend (port 5173):** `.\run_frontend.bat` (or `./run_frontend.sh`) — UI at `http://localhost:5173`.
4. **Offline Evaluation:** `backend\.venv\Scripts\python.exe scripts\evaluate.py`
5. **Automated Tests:** `backend\.venv\Scripts\python.exe -m pytest tests -v`.

## API Contract
`GET /api/health` · `POST /api/simulate/start` · `POST /api/simulate/stop` · `GET /api/simulate/status` · `GET /api/events` · `GET /api/alerts` · `GET /api/alerts/{id}` · `POST /api/alerts/{id}/block` · `POST /api/alerts/{id}/resolve` · `GET /api/blocklist` · `DELETE /api/blocklist/{ip}` · `GET /api/stats` · `GET /api/audit` · `GET/POST /api/settings/auto-block` · `POST /api/reset` · `WS /ws/stream`.

## Limitations
- **Synthetic telemetry only**: Real-world encrypted traffic, NAT, and noisy background scanners require retraining the `IsolationForest` baseline on representative lab/org traffic.
- **Single-process SQLite & in-memory state**: Sliding windows, rate limiter, and Gemini cache live in process memory; scaling horizontally requires externalizing state.
- **No RBAC/auth in hackathon MVP**: Control endpoints are rate-limited for local demo use and should sit behind SSO/RBAC before production exposure.

## Feasibility & Production Roadmap
1. **Lab Sensor Ingestion**: Replace the synthetic simulator with read-only log collectors ingesting **Zeek** / **Suricata** EVE JSON (or lab PCAP replay) over a message queue (Kafka / Redis Streams).
2. **Database Swap**: Data access is already isolated in `backend/app/db.py` for a drop-in migration from SQLite to **PostgreSQL / TimescaleDB**.
3. **Multi-Tenant & Multi-Sensor**: Add `tenant_id` / `sensor_id` columns, JWT/SSO auth, and RBAC roles (`viewer`, `analyst`, `admin`).
4. **SIEM & SOAR Integration**: Export ECS/CEF alerts to Wazuh/Splunk/Elastic and trigger real firewall/EDR playbooks via webhooks with human-in-the-loop approval.
5. **Continuous ML Feedback**: Retrain anomaly models on analyst-verified benign windows and track drift.

## Documentation
- [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) — 3-minute live pitch script
- [docs/SLIDES_OUTLINE.md](docs/SLIDES_OUTLINE.md) — 8-slide deck mapped to judging criteria
- [CREDITS.md](CREDITS.md) — Open-source libraries, standards, and AI tools

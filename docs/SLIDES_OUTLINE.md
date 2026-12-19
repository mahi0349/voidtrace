# SentinelX / VoidTrace — 8-Slide Presentation Outline

Mapped directly to the Hackathon Judging Criteria (Problem Statement 9: *Design a System for Intrusion Detection*).

---

### Slide 1 — Problem & Real-World Impact *(Impact: 20 pts)*
- Small organizations, labs, and college IT teams face credential attacks, scans, floods, web exploits, and exfiltration.
- Enterprise SIEMs are costly, complex, and produce opaque alert storms.
- **Need:** An affordable, explainable, safe-to-test SOC console that tells analysts *what happened, why it matters, and what to do first*.

### Slide 2 — Our Solution: SentinelX (VoidTrace) *(Presentation: 10 pts)*
- Full-stack real-time IDS & Threat Analysis platform built with FastAPI + scikit-learn + React/Tailwind/Chart.js.
- **One-click Demo Mode** (`start.bat demo` / `?demo=1`).
- Highlights: Live telemetry, hybrid detection, explainable scoring, MITRE mapping, simulated auto-response, audit trail.

### Slide 3 — Architecture & Tech Stack *(Technical Implementation: 25 pts)*
- Show Mermaid diagram from `README.md`:
  `Simulator → Blocklist Gate → Hybrid Engine (Rules + IsolationForest) → Risk Scorer + MITRE → Explain/Playbook → SQLite → FastAPI REST + WebSocket → React SOC Console`.
- Clean modular separation (`db.py`, `rules.py`, `anomaly.py`, `scoring.py`, `mitre.py`, `explain.py`, `response.py`, `routers/`).
- Batched WebSocket updates (250ms flush) keep UI smooth under flood bursts.

### Slide 4 — Innovation: Hybrid Detection + Explainable Risk *(Innovation: 20 pts)*
- **Dual-layer detection:** Sliding-window stateful rules (5 attack classes) + `IsolationForest` trained on normal 10s behavior windows.
- **Transparent 0–100 Risk Formula:** `Rule (50) + ML Anomaly (25) + Repetition (15) + Target Asset Criticality (10)`.
- **Alert Deduplication:** Cooldown merging per `(src_ip, attack_type)` prevents alert fatigue while accumulating evidence IDs.
- **MITRE ATT&CK:** `T1110`, `T1046`, `T1498`, `T1048`, `T1190`.
- **Evidence-grounded AI:** 5-section deterministic template offline; optional Gemini enhancement (3s timeout, strict fact-only prompt, cached).

### Slide 5 — Live Demo *(Technical + Presentation)*
- Follow [DEMO_SCRIPT.md](DEMO_SCRIPT.md):
  1. Normal baseline (0 false positives).
  2. Brute-force burst → deduped alert + live chart movement.
  3. Drawer: Risk gauge, breakdown, MITRE, 5-section explanation, P1–P3 playbook.
  4. **Block IP (simulated)** → attacker traffic immediately flips to `BLOCKED` + Audit Log entry.

### Slide 6 — Measured Performance & Real-World Value *(Impact: 20 pts)*
- Table from `scripts/evaluate.py` (strictly blind to `sim_label`):
  - **100.0% Precision · 100.0% Recall · 0 False Positives** on normal baseline.
  - Sub-second detection for `web_attack` & `data_exfil`, ~2.7–5.0s for burst attacks (`port_scan`, `brute_force`, `dos_flood`).
- Clear value for junior admins: prioritized `P1/P2/P3` playbooks cut mean time to respond.

### Slide 7 — Feasibility, Scalability & Roadmap *(Feasibility: 15 pts)*
- **Today:** Clean REST/WS contract, DB indices on `timestamp` and `src_ip`, bounded memory windows, graceful shutdown.
- **Phase Next (Production Path):**
  1. Swap simulator → read-only **Zeek / Suricata** EVE JSON collectors in a lab.
  2. Swap SQLite → **PostgreSQL / TimescaleDB** (isolated in `db.py`).
  3. Multi-tenant / multi-sensor ingestion + SSO/RBAC.
  4. SIEM export (Wazuh/Elastic) & SOAR webhook playbooks.

### Slide 8 — Security, Privacy, Ethics & Team Contributions *(Ethics: 10 pts + Teamwork: 10 pts)*
- **Safe by Design:** 100% synthetic RFC 1918 / TEST-NET traffic enforced by a startup assertion; zero raw packet capture, zero real scanning, DB-only simulated blocking.
- **Hardened App:** Pydantic & IP validation, per-client rate limiting (HTTP 429), restricted CORS, sanitized payloads, zero secrets in repo.
- **Responsible AI:** Offline-first templates; optional Gemini prompt forbids inventing facts; no personal or real org data sent.
- **Team Contributions:** *(Fill in each member's role: Backend/ML, Frontend/UI, Security/Testing, Pitch/Docs.)*

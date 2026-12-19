# SentinelX / VoidTrace — 3-Minute Live Demo Script

**Goal:** Show safe, real-time intrusion detection, explainable scoring, simulated containment, and measurable accuracy in under 3 minutes.

**Pre-demo Setup (10 seconds before presenting):**
1. Run `.\start.bat` (or `.\start.bat demo` if you want mixed mode auto-started).
2. Click **↺ Reset** in the Simulator panel so counters start clean at `0`.
3. Confirm the top status pill reads: `Backend OK | Sim Idle | WS Live`.

---

## 0:00 – 0:25 | Hook & Safety Guarantee
- **Say:** *"Small IT teams can't afford enterprise SIEMs, and raw IDS logs are noisy and hard to explain. Meet **SentinelX (VoidTrace)** — a hybrid, explainable intrusion detection console."*
- **Point at:** Footer badge (`Simulation mode - no real network traffic is monitored or attacked.`) and top-bar status pill.
- **Say:** *"Everything runs locally on synthetic RFC 1918 / TEST-NET traffic — verified by a startup safety assertion — so it's 100% safe to demo."*

## 0:25 – 0:50 | Normal Baseline Traffic
- **Action:** Select **Normal Baseline**, intensity **3**, click **Start**.
- **Show:** Live Event Feed fills with green `success` events; Events/Min chart rises; **Total Alerts stays at 0**.
- **Say:** *"Under normal traffic, our sliding-window rules and IsolationForest stay quiet — zero false positives."*

## 0:50 – 1:30 | Launch Brute-Force Attack → Alert Fires
- **Action:** Switch dropdown to **Brute Force (SSH / Web)**, intensity **4**, click **Start**.
- **Show:** Amber `fail` login bursts appear in the Live Event Feed; within ~3 seconds a deduped **Brute Force** alert slides into the Alerts table; KPI Threat Level shifts upward; Risk Timeline and Attack Types charts update live.
- **Say:** *"Notice we don't spam 20 alerts for one attacker — our alert manager deduplicates per `(src_ip, attack_type)` within a 45-second cooldown and merges all evidence IDs."*

## 1:30 – 2:10 | Explainable AI & Risk Breakdown
- **Action:** Click the Brute Force alert row to open the **Alert Detail Drawer**.
- **Show:**
  1. Semicircle **Risk Score Gauge** (0–100).
  2. Stacked **Risk Score Breakdown** (`rule` / `ML anomaly` / `repetition` / `target asset`).
  3. **MITRE ATT&CK** badge (`T1110 — Brute Force, Credential Access`).
  4. **Explainable Threat Analysis** (5 sections: *What happened*, *Why it is suspicious*, *Likely attacker intent*, *Impact if ignored*, *Confidence*).
  5. Priority-ordered **P1/P2/P3 Playbook** and correlated **Evidence Event IDs**.
- **Say:** *"Even with zero API keys, every alert produces an evidence-grounded explanation using exact counts, ports, and scores — never hallucinating facts."*

## 2:10 – 2:40 | Simulated Containment & Audit Trail
- **Action:** Click **Block IP (simulated)** inside the drawer, then close the drawer.
- **Show:**
  1. The attacker IP immediately appears in the **Simulated Blocklist** panel.
  2. Back in the **Live Event Feed**, future events from that same attacker IP turn red with status `BLOCKED`.
  3. Open the **Audit Log** tab and show the recorded `block_ip` action (Who / Action / Target / Alert ID / When).
- **Say:** *"Optional **Auto-Block Critical** can automate this for score 90+ alerts, and every human or automated action is recorded in our audit trail."*

## 2:40 – 3:00 | Evaluation Metrics & Roadmap
- **Show:** Terminal output of `scripts/evaluate.py` (or README table): **100% Precision, 100% Recall, 0 False Positives** across 6 simulated scenarios (`brute_force`, `port_scan`, `dos_flood`, `data_exfil`, `web_attack`, plus `normal`).
- **Say:** *"Detection never sees ground-truth `sim_label` — that's strictly for evaluation. Next step: plug in Zeek/Suricata EVE JSON in a lab, swap SQLite for PostgreSQL, and add multi-tenant SSO/RBAC. Thank you!"*

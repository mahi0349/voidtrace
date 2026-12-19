"""Headless multi-seed evaluation script for VoidTrace hybrid detection.

Evaluates 9 scenarios across 5 random seeds using `sim_label` strictly as
ground truth (never seen by DetectionEngine):
  - normal (baseline false-positive check)
  - brute_force, port_scan, dos_flood, data_exfil, web_attack
  - web_encoded (double URL-encoded SQLi/XSS/traversal)
  - slow_exfil (chunked 60KB transfers below single-event threshold)
  - mixed (multi-stage bursts)

Usage:
  backend\\.venv\\Scripts\\python.exe scripts\\evaluate.py
"""

import random
import statistics
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.detection import DetectionEngine  # noqa: E402
from app.simulator import (  # noqa: E402
    EXTERNAL_ATTACKER_IPS,
    EXTERNAL_NORMAL_IPS,
    INTERNAL_HOSTS,
    INTERNAL_SERVERS,
    _make_brute_force_event,
    _make_data_exfil_event,
    _make_dos_flood_event,
    _make_normal_event,
    _make_port_scan_event,
    _make_web_attack_event,
)

SEEDS = [42, 101, 202, 303, 404]


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _generate_scenario_events(scenario: str, seed: int) -> list:
    rng = random.Random(seed)
    random.seed(seed)
    t = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    events = []

    if scenario == "normal":
        for _ in range(120):
            ev = _make_normal_event().model_copy(update={"timestamp": _iso(t)})
            events.append(ev)
            t += timedelta(seconds=rng.uniform(0.6, 1.4))
        return events

    # Lead-in normal traffic
    for _ in range(15):
        events.append(_make_normal_event().model_copy(update={"timestamp": _iso(t)}))
        t += timedelta(seconds=1.0)

    attacker = EXTERNAL_ATTACKER_IPS[seed % len(EXTERNAL_ATTACKER_IPS)]

    if scenario == "brute_force":
        for i in range(1, 15):
            ev = _make_brute_force_event(attacker, i, 14).model_copy(update={"timestamp": _iso(t)})
            events.append(ev)
            t += timedelta(seconds=0.8)

    elif scenario == "port_scan":
        target = INTERNAL_HOSTS[0]
        for p in range(20, 45):
            ev = _make_port_scan_event(attacker, target, p).model_copy(update={"timestamp": _iso(t)})
            events.append(ev)
            t += timedelta(seconds=0.3)

    elif scenario == "dos_flood":
        target = INTERNAL_SERVERS["web"]
        for _ in range(130):
            ev = _make_dos_flood_event([attacker], target, 443).model_copy(update={"timestamp": _iso(t)})
            events.append(ev)
            t += timedelta(seconds=0.05)

    elif scenario == "data_exfil":
        insider = INTERNAL_HOSTS[2]
        exfil_dst = EXTERNAL_NORMAL_IPS[0]
        for _ in range(20):
            ev = _make_data_exfil_event(insider, exfil_dst) if rng.random() < 0.5 else _make_normal_event()
            events.append(ev.model_copy(update={"timestamp": _iso(t)}))
            t += timedelta(seconds=1.0)

    elif scenario == "web_attack":
        for _ in range(25):
            ev = _make_web_attack_event(attacker) if rng.random() < 0.65 else _make_normal_event()
            events.append(ev.model_copy(update={"timestamp": _iso(t)}))
            t += timedelta(seconds=0.6)

    elif scenario == "web_encoded":
        encoded_payloads = [
            "GET /login?u=%27%20OR%201%3D1-- HTTP/1.1",
            "GET /s?q=%253Cscript%253Ealert(1)%253C%252Fscript%253E HTTP/1.1",
            "GET /f?p=%2e%2e%2f%2e%2e%2fetc%2fpasswd HTTP/1.1",
        ]
        for idx in range(15):
            ev = _make_web_attack_event(attacker).model_copy(
                update={
                    "timestamp": _iso(t),
                    "payload_snippet": encoded_payloads[idx % len(encoded_payloads)],
                    "sim_label": "web_attack",
                }
            )
            events.append(ev)
            t += timedelta(seconds=0.6)

    elif scenario == "slow_exfil":
        insider = INTERNAL_HOSTS[3]
        exfil_dst = EXTERNAL_NORMAL_IPS[5]
        for _ in range(7):
            ev = _make_data_exfil_event(insider, exfil_dst).model_copy(
                update={"timestamp": _iso(t), "bytes_out": 60_000, "sim_label": "data_exfil"}
            )
            events.append(ev)
            t += timedelta(seconds=2.0)

    elif scenario == "mixed":
        for p in range(20, 36):
            events.append(
                _make_port_scan_event(attacker, INTERNAL_HOSTS[0], p).model_copy(update={"timestamp": _iso(t)})
            )
            t += timedelta(seconds=0.3)
        for i in range(1, 10):
            events.append(
                _make_brute_force_event(attacker, i, 10).model_copy(update={"timestamp": _iso(t)})
            )
            t += timedelta(seconds=0.7)
        for _ in range(5):
            events.append(_make_web_attack_event(attacker).model_copy(update={"timestamp": _iso(t)}))
            t += timedelta(seconds=0.5)

    for _ in range(15):
        events.append(_make_normal_event().model_copy(update={"timestamp": _iso(t)}))
        t += timedelta(seconds=1.0)

    return events


def _parse_iso(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def _expected_label(scenario: str) -> str:
    if scenario == "web_encoded":
        return "web_attack"
    if scenario == "slow_exfil":
        return "data_exfil"
    return scenario


def evaluate_all() -> None:
    engine = DetectionEngine()
    stats = engine.initialize()
    print(
        f"IsolationForest trained on {stats['samples']} normal windows "
        f"(mean={stats['decision_mean']}, min={stats['decision_min']}, max={stats['decision_max']})\n"
    )

    scenarios = [
        "normal",
        "brute_force",
        "port_scan",
        "dos_flood",
        "data_exfil",
        "web_attack",
        "web_encoded",
        "slow_exfil",
        "mixed",
    ]

    header = (
        f"{'Scenario':<14} {'Seeds':>5} {'AvgAlerts':>9} {'Prec':>8} "
        f"{'Recall':>8} {'F1':>8} {'AvgLat(s)':>10} {'MaxRisk':>8}"
    )
    print(header)
    print("-" * len(header))

    macro_precs: list[float] = []
    macro_recs: list[float] = []

    for scenario in scenarios:
        expected = _expected_label(scenario)
        precs, recs, latencies, alert_counts, max_risks = [], [], [], [], []

        for seed in SEEDS:
            engine.reset()
            events = _generate_scenario_events(scenario, seed)
            attack_events = [e for e in events if e.sim_label not in (None, "normal")]
            first_attack_ts = _parse_iso(attack_events[0].timestamp) if attack_events else None

            unique_alerts = {}
            first_match_ts = None

            for ev in events:
                alert = engine.process_event(ev, persist=False)
                if alert is not None:
                    unique_alerts[alert.id] = alert
                    is_match = (
                        True
                        if scenario == "mixed" and alert.attack_type != "normal"
                        else alert.attack_type == expected
                    )
                    if scenario != "normal" and is_match and first_match_ts is None:
                        first_match_ts = _parse_iso(ev.timestamp)

            alerts_list = list(unique_alerts.values())
            alert_counts.append(len(alerts_list))
            max_risks.append(max((a.risk_score for a in alerts_list), default=0))

            if scenario == "normal":
                # False positives = any alert on normal-only traffic
                fp = len(alerts_list)
                precs.append(1.0 if fp == 0 else 0.0)
                continue

            if scenario == "mixed":
                expected_types = {"port_scan", "brute_force", "web_attack"}
                found_types = {a.attack_type for a in alerts_list}
                tp = len(found_types & expected_types)
                fp = sum(1 for a in alerts_list if a.attack_type not in expected_types and a.attack_type != "anomaly")
                fn = len(expected_types - found_types)
            else:
                tp = sum(1 for a in alerts_list if a.attack_type == expected)
                fp = sum(1 for a in alerts_list if a.attack_type != expected and a.attack_type != "anomaly")
                fn = 0 if tp > 0 else 1

            prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
            rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            precs.append(prec)
            recs.append(rec)
            if first_match_ts is not None and first_attack_ts is not None:
                latencies.append(max(0.0, first_match_ts - first_attack_ts))

        avg_alerts = statistics.mean(alert_counts)
        peak_risk = max(max_risks)

        if scenario == "normal":
            fp_free = statistics.mean(precs) * 100
            print(
                f"{scenario:<14} {len(SEEDS):>5} {avg_alerts:>9.1f} {fp_free:>7.1f}% "
                f"{'N/A':>8} {'N/A':>8} {'-':>10} {peak_risk:>8}"
            )
        else:
            p_mean = statistics.mean(precs)
            r_mean = statistics.mean(recs)
            f1 = (2 * p_mean * r_mean / (p_mean + r_mean)) if (p_mean + r_mean) > 0 else 0.0
            macro_precs.append(p_mean)
            macro_recs.append(r_mean)
            lat_str = f"{statistics.mean(latencies):9.2f}s" if latencies else "MISS"
            print(
                f"{scenario:<14} {len(SEEDS):>5} {avg_alerts:>9.1f} {p_mean * 100:>7.1f}% "
                f"{r_mean * 100:>7.1f}% {f1 * 100:>7.1f}% {lat_str:>10} {peak_risk:>8}"
            )

    print("-" * len(header))
    mp = statistics.mean(macro_precs)
    mr = statistics.mean(macro_recs)
    mf1 = (2 * mp * mr / (mp + mr)) if (mp + mr) > 0 else 0.0
    print(f"{'MACRO AVG':<14} {len(SEEDS):>5} {'':>9} {mp * 100:>7.1f}% {mr * 100:>7.1f}% {mf1 * 100:>7.1f}%")


if __name__ == "__main__":
    evaluate_all()

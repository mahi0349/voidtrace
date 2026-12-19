"""Headless evaluation script for VoidTrace Phase 2 hybrid detection.

Runs each simulated scenario offline through the real DetectionEngine
(with synthetic timestamps matching real simulator speeds) and computes:
  - Precision, Recall, F1 (using `sim_label` strictly as ground truth)
  - False Positive Rate on normal baseline traffic
  - Detection Latency (time from first attack event to first matching alert)

Usage:
  backend\\.venv\\Scripts\\python.exe scripts\\evaluate.py
"""

import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Allow importing `app.*` from backend/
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


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _generate_scenario_events(scenario: str, seed: int = 123) -> list:
    """Build deterministic synthetic event sequences with realistic timestamps."""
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

    # Lead-in normal events so baseline looks realistic.
    for _ in range(15):
        ev = _make_normal_event().model_copy(update={"timestamp": _iso(t)})
        events.append(ev)
        t += timedelta(seconds=1.0)

    attacker = EXTERNAL_ATTACKER_IPS[0]

    if scenario == "brute_force":
        burst_len = 14
        for i in range(1, burst_len + 1):
            ev = _make_brute_force_event(attacker, i, burst_len).model_copy(
                update={"timestamp": _iso(t)}
            )
            events.append(ev)
            t += timedelta(seconds=0.8)

    elif scenario == "port_scan":
        ports = list(range(20, 45))
        target = INTERNAL_HOSTS[0]
        for p in ports:
            ev = _make_port_scan_event(attacker, target, p).model_copy(
                update={"timestamp": _iso(t)}
            )
            events.append(ev)
            t += timedelta(seconds=0.3)

    elif scenario == "dos_flood":
        target = INTERNAL_SERVERS["web"]
        for _ in range(130):
            ev = _make_dos_flood_event([attacker], target, 443).model_copy(
                update={"timestamp": _iso(t)}
            )
            events.append(ev)
            t += timedelta(seconds=0.05)

    elif scenario == "data_exfil":
        insider = INTERNAL_HOSTS[2]
        exfil_dst = EXTERNAL_NORMAL_IPS[0]
        for _ in range(20):
            if rng.random() < 0.5:
                ev = _make_data_exfil_event(insider, exfil_dst)
            else:
                ev = _make_normal_event()
            events.append(ev.model_copy(update={"timestamp": _iso(t)}))
            t += timedelta(seconds=1.0)

    elif scenario == "web_attack":
        for _ in range(25):
            if rng.random() < 0.65:
                ev = _make_web_attack_event(attacker)
            else:
                ev = _make_normal_event()
            events.append(ev.model_copy(update={"timestamp": _iso(t)}))
            t += timedelta(seconds=0.6)

    # Trailing normal events.
    for _ in range(15):
        ev = _make_normal_event().model_copy(update={"timestamp": _iso(t)})
        events.append(ev)
        t += timedelta(seconds=1.0)

    return events


def _parse_iso(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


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
    ]

    header = (
        f"{'Scenario':<14} {'Events':>6} {'Alerts':>6} {'TP':>4} {'FP':>4} {'FN':>4} "
        f"{'Prec':>7} {'Recall':>7} {'Latency(s)':>11} {'MaxRisk':>8}"
    )
    print(header)
    print("-" * len(header))

    total_tp = total_fp = total_fn = 0

    for scenario in scenarios:
        engine.reset()
        events = _generate_scenario_events(scenario, seed=42)

        # Ground-truth attack timestamps (NEVER passed into engine).
        attack_events = [e for e in events if e.sim_label == scenario and scenario != "normal"]
        first_attack_ts = _parse_iso(attack_events[0].timestamp) if attack_events else None

        unique_alerts = {}
        first_match_ts = None

        for ev in events:
            alert = engine.process_event(ev, persist=False)
            if alert is not None:
                unique_alerts[alert.id] = alert
                if (
                    scenario != "normal"
                    and alert.attack_type == scenario
                    and first_match_ts is None
                ):
                    first_match_ts = _parse_iso(ev.timestamp)

        alerts_list = list(unique_alerts.values())
        max_risk = max((a.risk_score for a in alerts_list), default=0)

        if scenario == "normal":
            tp = 0
            fn = 0
            fp = len(alerts_list)
            prec_str = "N/A"
            rec_str = "N/A"
            lat_str = "-"
        else:
            tp = sum(1 for a in alerts_list if a.attack_type == scenario)
            fp = sum(1 for a in alerts_list if a.attack_type != scenario)
            fn = 0 if tp > 0 else 1
            prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
            rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            prec_str = f"{prec * 100:6.1f}%"
            rec_str = f"{rec * 100:6.1f}%"
            if first_match_ts is not None and first_attack_ts is not None:
                lat_str = f"{max(0.0, first_match_ts - first_attack_ts):10.2f}s"
            else:
                lat_str = "MISS"

        total_tp += tp
        total_fp += fp
        total_fn += fn

        print(
            f"{scenario:<14} {len(events):>6} {len(alerts_list):>6} {tp:>4} {fp:>4} {fn:>4} "
            f"{prec_str:>7} {rec_str:>7} {lat_str:>11} {max_risk:>8}"
        )

    print("-" * len(header))
    overall_prec = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 0.0
    overall_rec = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0.0
    print(
        f"{'OVERALL':<14} {'':>6} {'':>6} {total_tp:>4} {total_fp:>4} {total_fn:>4} "
        f"{overall_prec * 100:6.1f}% {overall_rec * 100:6.1f}%"
    )


if __name__ == "__main__":
    evaluate_all()

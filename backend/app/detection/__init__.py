"""Hybrid intrusion detection engine & alert manager for VoidTrace.

Combines:
1. Stateful sliding-window rules (`rules.py`)
2. IsolationForest behavioral anomaly detection (`anomaly.py`)
3. Explainable 0-100 risk scoring (`scoring.py`)
4. MITRE ATT&CK mapping (`mitre.py`)
5. Structured explanations (`explain.py`) & response playbooks (`response.py`)
6. Alert deduplication/merging per (src_ip, attack_type) within a cooldown window
7. Optional simulated auto-blocking for critical alerts

NOTE: Detection logic MUST NEVER read `event.sim_label`. That field exists
solely for demo display and evaluation metrics.
"""

import logging
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Optional

from app.db import (
    add_to_blocklist,
    get_alert_by_id,
    get_alert_counts_by_ip,
    insert_audit_log,
    upsert_alert,
)
from app.detection.anomaly import AnomalyDetector
from app.detection.rules import RuleEngine, RuleMatch
from app.detection.scoring import calculate_risk_score
from app.explain import build_template_explanation
from app.mitre import get_mitre_mapping
from app.models import Alert, Event
from app.response import get_auto_block_critical, get_playbook

logger = logging.getLogger("voidtrace.detection")

# Cooldown window for deduplicating repeated alerts for the same (src_ip, attack_type).
ALERT_COOLDOWN_SEC = 45.0
# Minimum IsolationForest score to emit a standalone anomaly alert when no rule fired.
ANOMALY_ONLY_THRESHOLD = 0.85
ML_CONFIRM_WINDOW_SEC = 30.0
ML_CONFIRM_MIN_HITS = 2
MAX_EVIDENCE_IDS = 30
KILL_CHAIN_WINDOW_SEC = 900.0  # 15-minute cross-tactic correlation window


def _parse_ts(ts: str) -> float:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


class DetectionEngine:
    """Stateful hybrid detection pipeline + cooldown alert manager."""

    def __init__(
        self,
        cooldown_sec: float = ALERT_COOLDOWN_SEC,
        anomaly_only_threshold: float = ANOMALY_ONLY_THRESHOLD,
    ) -> None:
        self.rules = RuleEngine()
        self.anomaly = AnomalyDetector()
        self.cooldown_sec = cooldown_sec
        self.anomaly_only_threshold = anomaly_only_threshold

        # Active alerts keyed by (src_ip, attack_type) -> (last_ts, Alert)
        self._active_alerts: dict[tuple[str, str], tuple[float, Alert]] = {}
        # Prior alert counts per source IP (drives repetition_points)
        self._src_alert_counts: dict[str, int] = {}
        # Cross-tactic kill-chain tracking: src_ip -> deque[(ts, tactic)]
        self._src_tactics: dict[str, deque[tuple[float, str]]] = {}
        # 2-window confirmation for standalone ML-only alerts: src_ip -> deque[ts]
        self._ml_confirm_hits: dict[str, deque[float]] = {}

    def initialize(self) -> dict:
        """Train the IsolationForest anomaly model and warm IP repetition counts."""
        stats = self.anomaly.train()
        try:
            self._src_alert_counts.update(get_alert_counts_by_ip())
        except Exception:
            # DB may not be initialized in standalone unit tests.
            pass
        return stats

    def reset(self) -> None:
        """Reset runtime windows and dedupe cache (keeps trained ML model)."""
        self.rules.reset()
        self.anomaly.reset()
        self._active_alerts.clear()
        self._src_alert_counts.clear()
        self._src_tactics.clear()
        self._ml_confirm_hits.clear()

    def process_event(
        self, event: Event, persist: bool = True
    ) -> Optional[Alert]:
        """Run rules + anomaly + scoring + MITRE + explain + playbook on one event.

        Returns the created/updated Alert if triggered, else None.
        NEVER inspects `event.sim_label`.
        """
        rule_matches = self.rules.evaluate(event)
        anomaly_res = self.anomaly.score_event(event)
        ts = _parse_ts(event.timestamp)

        primary_rule: Optional[RuleMatch] = None
        if rule_matches:
            primary_rule = max(rule_matches, key=lambda m: m.rule_points)

        if primary_rule is not None:
            attack_type = primary_rule.attack_type
            rule_points = primary_rule.rule_points
            evidence_ids = list(primary_rule.evidence_event_ids)
            rule_summary = primary_rule.summary
            target_ip = primary_rule.target_ip or event.dst_ip
            target_port = (
                primary_rule.target_port
                if primary_rule.target_port is not None
                else event.dst_port
            )
        elif anomaly_res.score >= self.anomaly_only_threshold:
            # 2-hit confirmation prevents isolated normal spikes from becoming false alerts.
            if len(self._ml_confirm_hits) >= 2000 and event.src_ip not in self._ml_confirm_hits:
                self._ml_confirm_hits.pop(next(iter(self._ml_confirm_hits)), None)
            mwin = self._ml_confirm_hits.setdefault(event.src_ip, deque())
            while mwin and mwin[0] < ts - ML_CONFIRM_WINDOW_SEC:
                mwin.popleft()
            mwin.append(ts)
            if len(mwin) < ML_CONFIRM_MIN_HITS:
                return None

            attack_type = "anomaly"
            rule_points = 18
            evidence_ids = list(anomaly_res.evidence_event_ids)
            rule_summary = ""
            target_ip = event.dst_ip
            target_port = event.dst_port
        else:
            return None

        key = (event.src_ip, attack_type)
        existing_entry = self._active_alerts.get(key)
        is_merge = (
            existing_entry is not None
            and (ts - existing_entry[0]) <= self.cooldown_sec
        )

        # Status-aware dedupe: if an alert was resolved in DB, do not overwrite it;
        # start a fresh alert for resumed activity. If blocked, keep it suppressed.
        if is_merge and existing_entry is not None and persist:
            db_existing = get_alert_by_id(existing_entry[1].id)
            if db_existing is not None:
                if db_existing.status == "resolved":
                    is_merge = False
                elif db_existing.status == "blocked":
                    return None

        mitre = get_mitre_mapping(attack_type)
        actions = get_playbook(attack_type)

        # Cross-tactic kill-chain correlation per source IP (15-min window)
        if len(self._src_tactics) >= 2000 and event.src_ip not in self._src_tactics:
            self._src_tactics.pop(next(iter(self._src_tactics)), None)
        t_win = self._src_tactics.setdefault(event.src_ip, deque())
        while t_win and t_win[0][0] < ts - KILL_CHAIN_WINDOW_SEC:
            t_win.popleft()
        t_win.append((ts, mitre.tactic))
        distinct_tactics = sorted({tactic for _, tactic in t_win})
        is_kill_chain = len(distinct_tactics) >= 2
        kill_chain_bonus = 10 if is_kill_chain else 0

        # Repetition score counts prior alerts + kill-chain escalation.
        prior_count = self._src_alert_counts.get(event.src_ip, 0)
        risk_score, severity, breakdown = calculate_risk_score(
            rule_points=rule_points,
            anomaly_score=anomaly_res.score,
            prior_alert_count=prior_count,
            target_ip=target_ip,
            target_port=target_port,
            kill_chain_bonus=kill_chain_bonus,
        )

        if is_merge and existing_entry is not None:
            _, existing = existing_entry
            merged_evidence = list(
                dict.fromkeys(existing.evidence_event_ids + evidence_ids)
            )[-MAX_EVIDENCE_IDS:]

            if risk_score >= existing.risk_score:
                new_risk, new_severity, new_breakdown = risk_score, severity, breakdown
            else:
                new_risk = existing.risk_score
                new_severity = existing.severity
                new_breakdown = existing.score_breakdown

            explanation = build_template_explanation(
                event=event,
                attack_type=attack_type,
                rule_summary=rule_summary,
                anomaly_score=anomaly_res.score,
                features=anomaly_res.features,
                risk_score=new_risk,
                severity=new_severity,
                breakdown=new_breakdown,
                top_features=anomaly_res.top_features,
            )
            if is_kill_chain:
                explanation += (
                    f"\nMulti-stage kill-chain correlation: source {event.src_ip} triggered "
                    f"{len(distinct_tactics)} MITRE tactics ({', '.join(distinct_tactics)}) within 15m."
                )

            status = existing.status
            if persist and new_severity == "critical" and status == "open" and get_auto_block_critical():
                status = "blocked"
                add_to_blocklist(
                    ip=event.src_ip,
                    reason=f"Auto-blocked critical {attack_type} (risk {new_risk})",
                    alert_id=existing.id,
                )
                insert_audit_log(
                    actor="auto-response",
                    action="auto_block_ip",
                    target=event.src_ip,
                    alert_id=existing.id,
                    details=(
                        f"Critical {attack_type} alert reached risk {new_risk}/100; "
                        "simulated block applied automatically."
                    ),
                )

            updated = existing.model_copy(
                update={
                    "risk_score": new_risk,
                    "severity": new_severity,
                    "score_breakdown": new_breakdown,
                    "evidence_event_ids": merged_evidence,
                    "explanation": explanation,
                    "recommended_actions": actions,
                    "status": status,
                }
            )
            self._active_alerts[key] = (ts, updated)
            if persist:
                upsert_alert(updated)
            return updated

        # Brand new alert
        if len(self._active_alerts) >= 2000:
            self._active_alerts.clear()
        if len(self._src_alert_counts) >= 2000:
            for old_ip in list(self._src_alert_counts.keys())[:500]:
                self._src_alert_counts.pop(old_ip, None)
        self._src_alert_counts[event.src_ip] = prior_count + 1
        alert_id = f"alt-{uuid.uuid4().hex[:12]}"
        explanation = build_template_explanation(
            event=event,
            attack_type=attack_type,
            rule_summary=rule_summary,
            anomaly_score=anomaly_res.score,
            features=anomaly_res.features,
            risk_score=risk_score,
            severity=severity,
            breakdown=breakdown,
            top_features=anomaly_res.top_features,
        )
        if is_kill_chain:
            explanation += (
                f"\nMulti-stage kill-chain correlation: source {event.src_ip} triggered "
                f"{len(distinct_tactics)} MITRE tactics ({', '.join(distinct_tactics)}) within 15m."
            )

        status = "open"
        if persist and severity == "critical" and get_auto_block_critical():
            status = "blocked"
            add_to_blocklist(
                ip=event.src_ip,
                reason=f"Auto-blocked critical {attack_type} (risk {risk_score})",
                alert_id=alert_id,
            )
            insert_audit_log(
                actor="auto-response",
                action="auto_block_ip",
                target=event.src_ip,
                alert_id=alert_id,
                details=(
                    f"Critical {attack_type} alert triggered at risk {risk_score}/100; "
                    "simulated block applied automatically."
                ),
            )

        alert = Alert(
            id=alert_id,
            created_at=event.timestamp,
            src_ip=event.src_ip,
            attack_type=attack_type,
            severity=severity,
            risk_score=risk_score,
            score_breakdown=breakdown,
            mitre=mitre,
            evidence_event_ids=list(dict.fromkeys(evidence_ids))[-MAX_EVIDENCE_IDS:],
            explanation=explanation,
            recommended_actions=actions,
            status=status,
        )
        self._active_alerts[key] = (ts, alert)
        if persist:
            upsert_alert(alert)
        return alert


# Singleton engine shared across the FastAPI app and simulator.
engine = DetectionEngine()


def init_detection() -> dict:
    """Train ML models and prepare the hybrid detection engine."""
    return engine.initialize()


def reset_detection_state() -> None:
    """Clear sliding windows and dedupe cache."""
    engine.reset()


def process_event(event: Event, persist: bool = True) -> Optional[Alert]:
    """Process a single non-blocked event through the singleton engine."""
    return engine.process_event(event, persist=persist)


def record_false_positive(src_ip: str) -> None:
    """Decrement prior alert count for an IP after analyst false-positive feedback."""
    cur = engine._src_alert_counts.get(src_ip, 0)
    if cur > 1:
        engine._src_alert_counts[src_ip] = cur - 1
    else:
        engine._src_alert_counts.pop(src_ip, None)

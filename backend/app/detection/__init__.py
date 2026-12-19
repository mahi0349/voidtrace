"""Hybrid intrusion detection package (rules + ML anomaly + risk scoring).

In Phase 1, `process_event` is intentionally a stub hook so the event pipeline
(simulator -> SQLite -> detection hook -> WebSocket broadcast) is wired up early.
Phase 2 will implement rules, IsolationForest anomaly detection, and scoring here.
"""

from typing import Optional
from app.models import Alert, Event


def process_event(event: Event) -> Optional[Alert]:
    """Inspect a non-blocked event and optionally emit an Alert.

    NOTE: Detection logic MUST never read `event.sim_label`. That field exists
    solely for demo display and evaluation metrics.
    """
    _ = event
    return None

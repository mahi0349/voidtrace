"""Sliding-window, per-source-IP stateful rule engine for VoidTrace.

SAFETY & INTEGRITY:
- Thresholds live in a single `RULE_CONFIG` dict for easy tuning and explanation.
- NEVER reads `event.sim_label`. That field is ground truth for metrics only.
"""

import ipaddress
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from app.models import Event

# All configurable thresholds in one place so judges can inspect and tune them.
RULE_CONFIG: dict = {
    "brute_force": {
        "window_sec": 60,
        "min_failed_logins": 5,
        "base_rule_points": 38,
        "success_after_fail_bonus": 12,  # Total capped at 50
    },
    "port_scan": {
        "window_sec": 30,
        "min_distinct_ports": 10,
        "base_rule_points": 36,
    },
    "dos_flood": {
        "window_sec": 10,
        "min_requests_per_src": 100,
        "min_requests_per_dst": 300,
        "base_rule_points": 44,
    },
    "data_exfil": {
        "window_sec": 60,
        "bytes_out_threshold": 150_000,  # Single-event or burst outbound bytes
        "zscore_threshold": 3.0,
        "baseline_mean_bytes": 4_500.0,
        "baseline_std_bytes": 3_500.0,
        "base_rule_points": 42,
    },
    "web_attack": {
        "base_rule_points": 40,
    },
}

# Compiled regex signatures for common web attack patterns (payload_snippet only).
WEB_ATTACK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "SQL Injection",
        re.compile(
            r"(\bunion\b\s+\bselect\b|\bor\b\s+1\s*=\s*1|\band\b\s+1\s*=\s*1|"
            r"'\s*or\s*'|--\s|;\s*drop\s+table|\bselect\b.+\bfrom\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "Cross-Site Scripting (XSS)",
        re.compile(
            r"(<\s*script\b|javascript:|onerror\s*=|onload\s*=|<\s*img\b[^>]*onerror)",
            re.IGNORECASE,
        ),
    ),
    (
        "Path Traversal",
        re.compile(
            r"(\.\./|\.\.\\|/etc/passwd|windows[/\\]win\.ini|%2e%2e%2f)",
            re.IGNORECASE,
        ),
    ),
    (
        "Command Injection",
        re.compile(
            r"(;\s*(cat|ls|whoami|id|curl|wget|bash|sh)\b|\|\s*(cat|whoami|sh|bash)\b|"
            r"`[^`]+`|\$\([^)]+\))",
            re.IGNORECASE,
        ),
    ),
]


def _parse_ts(ts: str) -> float:
    """Convert an ISO-8601 UTC timestamp string into epoch seconds."""
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


INTERNAL_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_internal_ip(ip: str) -> bool:
    """Return True if the IP belongs to RFC 1918 private LAN space.

    Explicitly excludes RFC 5737 TEST-NET ranges (198.51.100.0/24, 203.0.113.0/24)
    so simulated external destinations are treated as external.
    """
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in INTERNAL_NETWORKS)
    except ValueError:
        return False


MAX_TRACKED_KEYS = 2000


def _prune(window: deque, cutoff: float) -> None:
    """Evict entries older than `cutoff` epoch seconds from the left of a deque."""
    while window and window[0][0] < cutoff:
        window.popleft()


def _cap_dict_size(store: dict, max_keys: int = MAX_TRACKED_KEYS) -> None:
    """Bound in-memory dict growth by dropping oldest entries when over capacity."""
    if len(store) >= max_keys:
        for old_key in list(store.keys())[: max_keys // 4]:
            store.pop(old_key, None)


@dataclass
class RuleMatch:
    """Represents a deterministic rule hit produced by RuleEngine."""

    attack_type: str
    rule_points: int
    evidence_event_ids: list[str] = field(default_factory=list)
    summary: str = ""
    target_ip: Optional[str] = None
    target_port: Optional[int] = None
    compromised_after_fail: bool = False


class RuleEngine:
    """Stateful sliding-window rule evaluator keyed by source/destination IP."""

    def __init__(self, config: Optional[dict] = None) -> None:
        self.config = config or RULE_CONFIG
        # Per-source failed login timestamps: src_ip -> deque[(ts, event_id)]
        self._failed_logins: dict[str, deque[tuple[float, str]]] = {}
        # Per-source port probe history: src_ip -> deque[(ts, dst_port, event_id)]
        self._port_history: dict[str, deque[tuple[float, int, str]]] = {}
        # Per-source request timestamps: src_ip -> deque[(ts, event_id)]
        self._src_requests: dict[str, deque[tuple[float, str]]] = {}
        # Per-destination request timestamps: dst_ip -> deque[(ts, event_id)]
        self._dst_requests: dict[str, deque[tuple[float, str]]] = {}

    def reset(self) -> None:
        """Clear all sliding windows (used between headless evaluation runs)."""
        self._failed_logins.clear()
        self._port_history.clear()
        self._src_requests.clear()
        self._dst_requests.clear()

    def evaluate(self, event: Event) -> list[RuleMatch]:
        """Evaluate a single event against all rules. Never reads `sim_label`."""
        ts = _parse_ts(event.timestamp)
        matches: list[RuleMatch] = []

        bf = self._check_brute_force(event, ts)
        if bf:
            matches.append(bf)

        ps = self._check_port_scan(event, ts)
        if ps:
            matches.append(ps)

        dos = self._check_dos_flood(event, ts)
        if dos:
            matches.append(dos)

        exfil = self._check_data_exfil(event)
        if exfil:
            matches.append(exfil)

        web = self._check_web_attack(event)
        if web:
            matches.append(web)

        return matches

    def _check_brute_force(self, event: Event, ts: float) -> Optional[RuleMatch]:
        if event.event_type != "login_attempt":
            return None

        cfg = self.config["brute_force"]
        _cap_dict_size(self._failed_logins)
        window = self._failed_logins.setdefault(event.src_ip, deque())
        _prune(window, ts - cfg["window_sec"])

        if event.status == "fail":
            window.append((ts, event.id))
            if len(window) >= cfg["min_failed_logins"]:
                evidence = [eid for _, eid in list(window)[-15:]]
                return RuleMatch(
                    attack_type="brute_force",
                    rule_points=cfg["base_rule_points"],
                    evidence_event_ids=evidence,
                    summary=(
                        f"{len(window)} failed login attempts from {event.src_ip} "
                        f"within {cfg['window_sec']}s targeting {event.dst_ip}:{event.dst_port}"
                    ),
                    target_ip=event.dst_ip,
                    target_port=event.dst_port,
                )
        elif event.status == "success" and len(window) >= cfg["min_failed_logins"]:
            evidence = [eid for _, eid in list(window)[-14:]] + [event.id]
            pts = min(50, cfg["base_rule_points"] + cfg["success_after_fail_bonus"])
            return RuleMatch(
                attack_type="brute_force",
                rule_points=pts,
                evidence_event_ids=evidence,
                summary=(
                    f"Successful login after {len(window)} failed attempts from "
                    f"{event.src_ip} within {cfg['window_sec']}s (possible compromise)"
                ),
                target_ip=event.dst_ip,
                target_port=event.dst_port,
                compromised_after_fail=True,
            )
        return None

    def _check_port_scan(self, event: Event, ts: float) -> Optional[RuleMatch]:
        cfg = self.config["port_scan"]
        _cap_dict_size(self._port_history)
        window = self._port_history.setdefault(event.src_ip, deque())
        _prune(window, ts - cfg["window_sec"])

        window.append((ts, event.dst_port, event.id))
        distinct_ports = {port for _, port, _ in window}

        if len(distinct_ports) >= cfg["min_distinct_ports"]:
            evidence = [eid for _, _, eid in list(window)[-15:]]
            return RuleMatch(
                attack_type="port_scan",
                rule_points=cfg["base_rule_points"],
                evidence_event_ids=evidence,
                summary=(
                    f"{len(distinct_ports)} distinct destination ports probed by "
                    f"{event.src_ip} within {cfg['window_sec']}s"
                ),
                target_ip=event.dst_ip,
                target_port=event.dst_port,
            )
        return None

    def _check_dos_flood(self, event: Event, ts: float) -> Optional[RuleMatch]:
        cfg = self.config["dos_flood"]
        cutoff = ts - cfg["window_sec"]

        _cap_dict_size(self._src_requests)
        src_win = self._src_requests.setdefault(event.src_ip, deque())
        _prune(src_win, cutoff)
        src_win.append((ts, event.id))

        _cap_dict_size(self._dst_requests)
        dst_win = self._dst_requests.setdefault(event.dst_ip, deque())
        _prune(dst_win, cutoff)
        dst_win.append((ts, event.id))

        if len(src_win) >= cfg["min_requests_per_src"]:
            evidence = [eid for _, eid in list(src_win)[-15:]]
            return RuleMatch(
                attack_type="dos_flood",
                rule_points=cfg["base_rule_points"],
                evidence_event_ids=evidence,
                summary=(
                    f"{len(src_win)} requests from {event.src_ip} in {cfg['window_sec']}s "
                    f"(threshold {cfg['min_requests_per_src']}) targeting {event.dst_ip}"
                ),
                target_ip=event.dst_ip,
                target_port=event.dst_port,
            )

        if len(dst_win) >= cfg["min_requests_per_dst"]:
            evidence = [eid for _, eid in list(dst_win)[-15:]]
            return RuleMatch(
                attack_type="dos_flood",
                rule_points=cfg["base_rule_points"],
                evidence_event_ids=evidence,
                summary=(
                    f"{len(dst_win)} total requests targeting {event.dst_ip} in "
                    f"{cfg['window_sec']}s (distributed flood threshold {cfg['min_requests_per_dst']})"
                ),
                target_ip=event.dst_ip,
                target_port=event.dst_port,
            )
        return None

    def _check_data_exfil(self, event: Event) -> Optional[RuleMatch]:
        # Only inspect internal -> external outbound transfers.
        if not (_is_internal_ip(event.src_ip) and not _is_internal_ip(event.dst_ip)):
            return None

        cfg = self.config["data_exfil"]
        mean = cfg["baseline_mean_bytes"]
        std = max(cfg["baseline_std_bytes"], 1.0)
        z_score = (event.bytes_out - mean) / std

        if event.bytes_out >= cfg["bytes_out_threshold"] or z_score >= cfg["zscore_threshold"]:
            return RuleMatch(
                attack_type="data_exfil",
                rule_points=cfg["base_rule_points"],
                evidence_event_ids=[event.id],
                summary=(
                    f"Large outbound transfer ({event.bytes_out:,} bytes, z={z_score:.1f}) "
                    f"from internal host {event.src_ip} to external IP {event.dst_ip}:{event.dst_port}"
                ),
                target_ip=event.dst_ip,
                target_port=event.dst_port,
            )
        return None

    def _check_web_attack(self, event: Event) -> Optional[RuleMatch]:
        if event.event_type != "http_request" or not event.payload_snippet:
            return None

        matched_categories = [
            name
            for name, pattern in WEB_ATTACK_PATTERNS
            if pattern.search(event.payload_snippet)
        ]
        if not matched_categories:
            return None

        cfg = self.config["web_attack"]
        return RuleMatch(
            attack_type="web_attack",
            rule_points=cfg["base_rule_points"],
            evidence_event_ids=[event.id],
            summary=(
                f"Web payload matched {', '.join(matched_categories)} signature "
                f"targeting {event.dst_ip}:{event.dst_port}"
            ),
            target_ip=event.dst_ip,
            target_port=event.dst_port,
        )

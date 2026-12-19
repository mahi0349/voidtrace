"""Incident response playbooks and runtime auto-response settings for VoidTrace.

Playbook actions are priority-ordered (highest urgency first) so a small SOC/IT
team knows exactly what to execute first during an incident.
"""

from threading import Lock

# Priority-ordered response playbooks per attack type.
PLAYBOOKS: dict[str, list[str]] = {
    "brute_force": [
        "P1 — Block source IP in the simulated blocklist to halt active login attempts.",
        "P1 — Enforce account lockout and rate-limiting on SSH / web authentication endpoints.",
        "P2 — Require MFA for all privileged and remote accounts.",
        "P2 — Rotate credentials for any account targeted or logged in after failures.",
        "P3 — Review authentication logs for lateral movement from the affected host.",
    ],
    "port_scan": [
        "P1 — Block source IP in the simulated blocklist to stop further reconnaissance.",
        "P2 — Review firewall rules and close unnecessary exposed ports.",
        "P2 — Enable port-scan rate-limiting or IDS alerting on perimeter gateways.",
        "P3 — Monitor scanned destination hosts for follow-up exploitation attempts.",
    ],
    "dos_flood": [
        "P1 — Block offending source IP(s) and apply strict per-IP rate limiting.",
        "P1 — Enable upstream traffic filtering and connection caps on the target service.",
        "P2 — Isolate saturated endpoints behind caching or failover capacity.",
        "P3 — Review service health, latency metrics, and recovery readiness.",
    ],
    "data_exfil": [
        "P1 — Isolate the internal source host to stop further outbound transfer.",
        "P1 — Block outbound traffic to the suspicious external destination IP.",
        "P2 — Inspect recent database/file access logs to identify exposed assets.",
        "P2 — Rotate service credentials and API keys accessible from the host.",
        "P3 — Notify incident lead and preserve evidence event IDs for forensics.",
    ],
    "web_attack": [
        "P1 — Block source IP in the simulated blocklist.",
        "P1 — Enable WAF rules covering SQLi, XSS, path traversal, and command injection.",
        "P2 — Validate, sanitize, and parameterize inputs on the targeted endpoint.",
        "P2 — Check web server logs for HTTP 200 responses indicating potential compromise.",
        "P3 — Rotate database/application credentials if data exposure is suspected.",
    ],
    "dns_tunneling": [
        "P1 — Isolate the internal host issuing high-entropy DNS queries.",
        "P1 — Block the suspicious parent domain / resolver egress path.",
        "P2 — Inspect DNS query logs for encoded payloads or staged exfiltration.",
        "P3 — Enforce DNS filtering and rate-limiting on internal resolvers.",
    ],
    "c2_beaconing": [
        "P1 — Isolate the internal host maintaining periodic external callbacks.",
        "P1 — Block outbound traffic to the external command-and-control IP.",
        "P2 — Capture process and persistence artifacts on the affected endpoint.",
        "P3 — Rotate credentials used on the host and monitor sibling endpoints.",
    ],
    "anomaly": [
        "P1 — Keep the source IP under heightened monitoring and rate-limit bursts.",
        "P2 — Compare observed event volume, port spread, and byte counts against host baseline.",
        "P2 — Escalate to manual block if suspicious activity repeats or targets critical assets.",
        "P3 — Document findings to tune detection thresholds and baseline features.",
    ],
}

DEFAULT_PLAYBOOK: list[str] = [
    "P1 — Investigate the correlated evidence events before taking containment action.",
    "P2 — Block or rate-limit the source IP if activity is confirmed unauthorized.",
    "P3 — Review firewall and authentication logs for related behavior.",
]


def get_playbook(attack_type: str) -> list[str]:
    """Return priority-ordered recommended response actions for an attack type."""
    return list(PLAYBOOKS.get(attack_type, DEFAULT_PLAYBOOK))


# Thread-safe runtime toggle for optional automatic containment of critical alerts.
# Default is OFF so analysts remain in the loop unless explicitly opted in.
_auto_block_lock = Lock()
_auto_block_critical = False


def get_auto_block_critical() -> bool:
    """Return whether critical alerts should automatically trigger simulated IP blocking."""
    with _auto_block_lock:
        return _auto_block_critical


def set_auto_block_critical(enabled: bool) -> bool:
    """Enable or disable automatic simulated blocking for critical alerts."""
    global _auto_block_critical
    with _auto_block_lock:
        _auto_block_critical = bool(enabled)
        return _auto_block_critical

"""Explainable AI module for VoidTrace alerts.

Generates structured, factual explanations with 5 required sections:
  - What happened
  - Why it is suspicious
  - Likely attacker intent
  - Impact if ignored
  - Confidence

Design & Responsible AI guarantees:
- Works 100% offline via deterministic evidence-grounded templates.
- When `GEMINI_API_KEY` is set, optionally enhances wording using ONLY the
  structured synthetic alert summary (no secrets, no real data).
- Strictly instructs the LLM not to invent any fact beyond the supplied evidence.
- Enforces a 3-second timeout and silently falls back to the template on any error.
- Caches Gemini-enhanced explanations in memory by alert ID.
"""

import json
import logging
import os
import urllib.error
import urllib.request
from typing import Optional

from app.mitre import get_mitre_mapping
from app.models import Alert, Event, ScoreBreakdown

logger = logging.getLogger("voidtrace.explain")

# In-memory cache of enhanced explanations keyed by alert_id.
_gemini_cache: dict[str, str] = {}

ATTACK_INTENT: dict[str, str] = {
    "brute_force": (
        "Gain unauthorized access to an SSH or web account by guessing credentials "
        "through rapid automated password attempts."
    ),
    "port_scan": (
        "Map open network services and identify vulnerable ports before launching "
        "a targeted exploitation phase."
    ),
    "dos_flood": (
        "Exhaust bandwidth, sockets, or application capacity to degrade or disrupt "
        "availability of the target service."
    ),
    "data_exfil": (
        "Quietly transfer sensitive internal files or database records to an external "
        "destination controlled by the adversary."
    ),
    "web_attack": (
        "Exploit input-handling flaws in the public-facing web application to read data, "
        "inject scripts, traverse directories, or execute commands."
    ),
    "dns_tunneling": (
        "Encode data or command-and-control traffic inside DNS subdomain queries "
        "to bypass traditional outbound firewall rules."
    ),
    "c2_beaconing": (
        "Maintain regular automated check-ins with an external command-and-control "
        "server to receive instructions or stage exfiltration."
    ),
    "anomaly": (
        "Probe or interact with internal systems in a pattern that deviates sharply from "
        "the learned baseline behavior."
    ),
}

ATTACK_IMPACT: dict[str, str] = {
    "brute_force": (
        "Compromised accounts could lead to unauthorized configuration changes, privilege "
        "escalation, or lateral movement inside the network."
    ),
    "port_scan": (
        "Attackers learn which internal services are exposed, increasing the likelihood of "
        "follow-on intrusion against weak or unpatched ports."
    ),
    "dos_flood": (
        "Legitimate users may experience timeouts or complete service outages until the "
        "traffic spike is filtered or blocked."
    ),
    "data_exfil": (
        "Confidential organizational records or credentials could be leaked externally, "
        "creating security, compliance, and reputational harm."
    ),
    "web_attack": (
        "Successful exploitation can expose database contents, hijack user sessions, read "
        "sensitive server files, or allow remote code execution."
    ),
    "dns_tunneling": (
        "Sensitive internal data could be silently leaked over DNS port 53, which is "
        "commonly permitted out of restricted networks."
    ),
    "c2_beaconing": (
        "An active beacon suggests a potentially compromised internal host awaiting "
        "further attacker commands or ransomware deployment."
    ),
    "anomaly": (
        "Unreviewed behavioral outliers can represent early-stage intrusion, misconfigured "
        "automation, or novel attacks missed by static rules."
    ),
}


def _confidence_label(breakdown: ScoreBreakdown, risk_score: int) -> str:
    """Derive an honest confidence statement from rule + ML score agreement."""
    rule_hit = breakdown.rule_points >= 30
    ml_hit = breakdown.anomaly_points >= 12
    if rule_hit and ml_hit:
        return (
            f"High — both deterministic rules ({breakdown.rule_points}/50 pts) and "
            f"IsolationForest ({breakdown.anomaly_points}/25 pts) agree "
            f"(total risk {risk_score}/100)."
        )
    if rule_hit:
        return (
            f"Moderate-High — triggered by deterministic rule signature "
            f"({breakdown.rule_points}/50 pts) with lower anomaly score "
            f"({breakdown.anomaly_points}/25 pts; total risk {risk_score}/100)."
        )
    if ml_hit:
        return (
            f"Moderate — flagged primarily by behavioral ML anomaly detection "
            f"({breakdown.anomaly_points}/25 pts) without a strong rule hit "
            f"({breakdown.rule_points}/50 pts; total risk {risk_score}/100)."
        )
    return (
        f"Low-Moderate — limited signal strength "
        f"(rule {breakdown.rule_points}/50, anomaly {breakdown.anomaly_points}/25; "
        f"total risk {risk_score}/100)."
    )


def build_template_explanation(
    event: Event,
    attack_type: str,
    rule_summary: str,
    anomaly_score: float,
    features: dict[str, float],
    risk_score: int,
    severity: str,
    breakdown: ScoreBreakdown,
    top_features: Optional[list[str]] = None,
) -> str:
    """Build a deterministic 5-section explanation grounded strictly in evidence."""
    mitre = get_mitre_mapping(attack_type)
    ev_count = int(features.get("event_count", 1))
    distinct_ports = int(features.get("distinct_ports", 1))
    fail_ratio = float(features.get("failed_ratio", 0.0))
    max_bytes_out = int(features.get("max_bytes_out", event.bytes_out))

    if rule_summary:
        what = (
            f"{rule_summary} ({mitre.technique_id} — {mitre.technique_name}, "
            f"tactic: {mitre.tactic})."
        )
    else:
        what = (
            f"Host {event.src_ip} generated traffic targeting {event.dst_ip}:{event.dst_port} "
            f"that diverged from the normal 10-second baseline."
        )

    evidence_parts = [
        f"window_events={ev_count}",
        f"distinct_ports={distinct_ports}",
        f"fail_ratio={fail_ratio:.2f}",
        f"max_bytes_out={max_bytes_out:,}B",
        f"anomaly_score={anomaly_score:.2f}",
    ]
    if event.payload_snippet:
        snippet = "".join(ch if ch.isprintable() else " " for ch in event.payload_snippet)[:80].strip()
        evidence_parts.append(f'matched_payload="{snippet}"')
    if top_features:
        evidence_parts.append(f"top_ml_deviations=[{', '.join(top_features)}]")

    why = (
        f"Evidence in the active detection window showed {', '.join(evidence_parts)}. "
        f"Risk breakdown: rule={breakdown.rule_points}/50, anomaly={breakdown.anomaly_points}/25, "
        f"repetition={breakdown.repetition_points}/15, target_asset={breakdown.target_points}/10 "
        f"(severity: {severity.upper()})."
    )

    intent = ATTACK_INTENT.get(attack_type, ATTACK_INTENT["anomaly"])
    impact = ATTACK_IMPACT.get(attack_type, ATTACK_IMPACT["anomaly"])
    confidence = _confidence_label(breakdown, risk_score)

    return (
        f"**What happened:** {what}\n"
        f"**Why it is suspicious:** {why}\n"
        f"**Likely attacker intent:** {intent}\n"
        f"**Impact if ignored:** {impact}\n"
        f"**Confidence:** {confidence}"
    )


def _call_gemini_for_explanation(alert: Alert) -> Optional[str]:
    """Call Gemini REST API with a 3s timeout. Returns None on any error/missing key."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None

    # Send ONLY structured synthetic alert metadata — never secrets or raw personal data.
    summary_payload = {
        "attack_type": alert.attack_type,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "score_breakdown": alert.score_breakdown.model_dump(),
        "mitre": alert.mitre.model_dump(),
        "src_ip": alert.src_ip,
        "evidence_event_count": len(alert.evidence_event_ids),
        "baseline_explanation": alert.explanation,
    }

    prompt = (
        "You are a SOC analyst writing a concise, factual explanation for a junior IT team.\n"
        "Use ONLY the facts provided in the JSON below. NEVER invent IPs, usernames, CVEs, "
        "timestamps, byte counts, or payloads that are not explicitly present.\n"
        "Return EXACTLY 5 lines using these bold labels:\n"
        "**What happened:** ...\n"
        "**Why it is suspicious:** ...\n"
        "**Likely attacker intent:** ...\n"
        "**Impact if ignored:** ...\n"
        "**Confidence:** ...\n\n"
        f"ALERT_FACTS:\n{json.dumps(summary_payload)}"
    )

    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.0-flash:generateContent?key={api_key}"
    )
    body = json.dumps(
        {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.1, "maxOutputTokens": 320},
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        text = raw["candidates"][0]["content"]["parts"][0]["text"].strip()
        if text and "**What happened:**" in text:
            return text
        return None
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError) as exc:
        logger.warning("Gemini explanation fallback for %s: %s", alert.id, exc)
        return None


def get_enhanced_explanation(alert: Alert) -> str:
    """Return cached Gemini explanation when configured, else deterministic template."""
    if not os.getenv("GEMINI_API_KEY", "").strip():
        return alert.explanation

    cached = _gemini_cache.get(alert.id)
    if cached is not None:
        return cached

    enhanced = _call_gemini_for_explanation(alert)
    if enhanced:
        # Bound cache size so long sessions never leak memory.
        if len(_gemini_cache) >= 500:
            oldest_key = next(iter(_gemini_cache))
            _gemini_cache.pop(oldest_key, None)
        _gemini_cache[alert.id] = enhanced
        return enhanced

    return alert.explanation


def clear_explanation_cache() -> None:
    """Clear the in-memory Gemini explanation cache."""
    _gemini_cache.clear()

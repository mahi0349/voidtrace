"""Alerts query, explainability, evidence drilldown, reports, and incident response router."""

from typing import Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse

from app.db import (
    add_alert_note,
    add_to_blocklist,
    get_alert_by_id,
    get_alert_notes,
    get_alerts,
    get_audit_logs,
    get_events_by_ids,
    insert_audit_log,
    update_alert_status,
)
from app.detection import record_false_positive
from app.explain import get_enhanced_explanation
from app.models import Alert, AlertNote, AlertNoteCreateRequest, AlertStatus, Event, Severity
from app.security import control_rate_limiter, sanitize_snippet
from app.threat_intel import enrich_ip

router = APIRouter(prefix="/api", tags=["alerts"])


@router.get("/alerts", response_model=list[Alert])
def list_alerts(
    severity: Optional[Severity] = Query(default=None),
    status: Optional[AlertStatus] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[Alert]:
    """Return detected alerts filtered by optional severity and status."""
    return get_alerts(severity=severity, status=status, limit=limit)


@router.get("/alerts/{alert_id}", response_model=Alert)
def get_alert(alert_id: str) -> Alert:
    """Return a single alert by ID, optionally enhanced via Gemini (cached, 3s timeout)."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )
    enhanced = get_enhanced_explanation(alert)
    if enhanced != alert.explanation:
        return alert.model_copy(update={"explanation": enhanced})
    return alert


@router.get("/alerts/{alert_id}/evidence", response_model=list[Event])
def get_alert_evidence(alert_id: str) -> list[Event]:
    """Return the full correlated Event records referenced by an alert."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )
    return get_events_by_ids(alert.evidence_event_ids)


@router.get("/alerts/{alert_id}/report")
def export_alert_report(
    alert_id: str,
    format: Literal["md", "json"] = Query(default="md"),
):
    """Export a shareable incident report in Markdown or JSON format."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )

    evidence = get_events_by_ids(alert.evidence_event_ids)
    notes = get_alert_notes(alert.id)
    intel = enrich_ip(alert.src_ip)
    related_audit = [
        row for row in get_audit_logs(limit=200) if row.alert_id == alert.id
    ]

    if format == "json":
        return {
            "alert": alert.model_dump(),
            "threat_intel": intel,
            "notes": notes,
            "evidence_events": [e.model_dump() for e in evidence],
            "audit_history": [r.model_dump() for r in related_audit],
        }

    lines = [
        f"# VoidTrace Incident Report — {alert.id}",
        "",
        f"- **Attack Type:** `{alert.attack_type}`",
        f"- **Severity:** `{alert.severity.upper()}` (**{alert.risk_score}/100**)",
        f"- **Status:** `{alert.status}`",
        f"- **Source IP:** `{alert.src_ip}` ({intel['badge']} · {intel['asn']} · {intel['country']})",
        f"- **Detected At:** `{alert.created_at}`",
        f"- **MITRE ATT&CK:** `{alert.mitre.technique_id}` — {alert.mitre.technique_name} (*{alert.mitre.tactic}*)",
        "",
        "## Score Breakdown",
        f"- Rule points: `{alert.score_breakdown.rule_points}/50`",
        f"- ML anomaly points: `{alert.score_breakdown.anomaly_points}/25`",
        f"- Repetition / Kill-chain points: `{alert.score_breakdown.repetition_points}/15`",
        f"- Target asset points: `{alert.score_breakdown.target_points}/10`",
        "",
        "## Explanation",
        alert.explanation,
        "",
        "## Recommended Response Playbook",
    ]
    for i, action in enumerate(alert.recommended_actions, start=1):
        lines.append(f"{i}. {action}")

    lines.extend(["", f"## Correlated Evidence Events ({len(evidence)})"])
    if evidence:
        lines.append("| Time | Dst | Type | Bytes Out | Status | Snippet |")
        lines.append("| :--- | :--- | :--- | ---: | :--- | :--- |")
        for ev in evidence:
            snip = (ev.payload_snippet or "").replace("|", "\\|").replace("\n", " ")[:60]
            lines.append(
                f"| {ev.timestamp} | {ev.dst_ip}:{ev.dst_port} | {ev.event_type} | "
                f"{ev.bytes_out} | {ev.status} | `{snip}` |"
            )
    else:
        lines.append("_No evidence rows found in local retention window._")

    lines.extend(["", f"## Analyst Investigation Notes ({len(notes)})"])
    if notes:
        for n in notes:
            lines.append(f"- `{n['created_at']}` **{n['author']}**: {n['content']}")
    else:
        lines.append("_No analyst notes recorded yet._")

    lines.extend(["", f"## Audit History ({len(related_audit)})"])
    if related_audit:
        for row in related_audit:
            lines.append(
                f"- `{row.timestamp}` **{row.actor}** `{row.action}` on `{row.target}` — {row.details}"
            )
    else:
        lines.append("_No analyst response actions recorded yet._")

    return PlainTextResponse(
        content="\n".join(lines) + "\n",
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="voidtrace-{alert.id}.md"'},
    )


@router.post("/alerts/{alert_id}/block", dependencies=[Depends(control_rate_limiter.check)])
def block_alert_source(alert_id: str) -> dict:
    """Simulated containment: add alert source IP to SQLite blocklist and mark alert blocked."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )

    reason = f"Blocked due to {alert.severity} {alert.attack_type} (risk {alert.risk_score}/100)"
    entry = add_to_blocklist(ip=alert.src_ip, reason=reason, alert_id=alert.id)
    updated = update_alert_status(alert.id, "blocked")
    insert_audit_log(
        actor="analyst",
        action="block_ip",
        target=alert.src_ip,
        alert_id=alert.id,
        details=f"Simulated block applied. Future events from {alert.src_ip} will be flagged blocked.",
    )
    return {
        "alert_id": alert.id,
        "ip": alert.src_ip,
        "status": updated.status if updated else "blocked",
        "blocklist_entry": entry.model_dump(),
        "simulated": True,
        "note": f"IP {alert.src_ip} added to simulated blocklist. Future traffic from this IP is flagged 'blocked'.",
    }


@router.post("/alerts/{alert_id}/resolve", dependencies=[Depends(control_rate_limiter.check)])
def resolve_alert(alert_id: str) -> dict:
    """Mark an alert as resolved and record an audit log entry."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )

    updated = update_alert_status(alert.id, "resolved")
    insert_audit_log(
        actor="analyst",
        action="resolve_alert",
        target=alert.src_ip,
        alert_id=alert.id,
        details=f"Alert {alert.id} ({alert.attack_type}, risk {alert.risk_score}/100) marked resolved.",
    )
    return {
        "alert_id": alert.id,
        "status": updated.status if updated else "resolved",
        "note": f"Alert {alert.id} marked as resolved.",
    }


@router.post("/alerts/{alert_id}/false-positive", dependencies=[Depends(control_rate_limiter.check)])
def mark_false_positive(alert_id: str) -> dict:
    """Mark an alert as a false positive (benign), adjust repetition count, and audit."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )

    updated = update_alert_status(alert.id, "resolved")
    record_false_positive(alert.src_ip)
    insert_audit_log(
        actor="analyst",
        action="mark_false_positive",
        target=alert.src_ip,
        alert_id=alert.id,
        details=(
            f"Marked {alert.attack_type} alert {alert.id} as false positive "
            f"(risk {alert.risk_score}/100) and reduced source repetition penalty."
        ),
    )
    return {
        "alert_id": alert.id,
        "status": updated.status if updated else "resolved",
        "false_positive": True,
        "note": f"Alert {alert.id} marked as false positive and logged.",
    }


@router.post("/alerts/{alert_id}/investigate", dependencies=[Depends(control_rate_limiter.check)])
def mark_investigating(alert_id: str) -> dict:
    """Transition an alert into 'investigating' status and record an audit entry."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )

    updated = update_alert_status(alert.id, "investigating")
    insert_audit_log(
        actor="analyst",
        action="investigate_alert",
        target=alert.src_ip,
        alert_id=alert.id,
        details=f"Alert {alert.id} ({alert.attack_type}) moved to investigating state.",
    )
    return {
        "alert_id": alert.id,
        "status": updated.status if updated else "investigating",
        "note": f"Alert {alert.id} is now under investigation.",
    }


@router.get("/alerts/{alert_id}/notes", response_model=list[AlertNote])
def list_alert_notes(alert_id: str) -> list[AlertNote]:
    """Return timestamped analyst investigation notes for an alert."""
    if get_alert_by_id(alert_id) is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )
    return [AlertNote(**n) for n in get_alert_notes(alert_id)]


@router.post(
    "/alerts/{alert_id}/notes",
    response_model=AlertNote,
    dependencies=[Depends(control_rate_limiter.check)],
)
def create_alert_note(alert_id: str, payload: AlertNoteCreateRequest) -> AlertNote:
    """Attach a timestamped analyst investigation note to an alert."""
    alert = get_alert_by_id(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' not found.",
        )
    safe_author = sanitize_snippet(payload.author, max_len=60) or "analyst"
    safe_content = sanitize_snippet(payload.content, max_len=1000)
    if not safe_content:
        raise HTTPException(status_code=400, detail="Note content cannot be empty.")

    note = add_alert_note(alert.id, safe_author, safe_content)
    insert_audit_log(
        actor=safe_author,
        action="add_note",
        target=alert.src_ip,
        alert_id=alert.id,
        details=f"Added investigation note on {alert.id}: {safe_content[:80]}",
    )
    return AlertNote(**note)

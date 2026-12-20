"""Allowlist and live rule threshold tuning router."""

from fastapi import APIRouter, Depends

from app.db import (
    add_to_allowlist,
    get_allowlist,
    insert_audit_log,
    remove_from_allowlist,
)
from app.detection import engine
from app.models import AllowlistAddRequest, AllowlistEntry, RuleThresholdsUpdate, ThreatIntel
from app.security import control_rate_limiter, sanitize_snippet, validate_ip_address
from app.threat_intel import enrich_ip

router = APIRouter(prefix="/api", tags=["settings"])


@router.get("/allowlist", response_model=list[AllowlistEntry])
def list_allowlist() -> list[AllowlistEntry]:
    """Return all trusted allowlisted IPs."""
    return [AllowlistEntry(**row) for row in get_allowlist()]


@router.post(
    "/allowlist",
    response_model=AllowlistEntry,
    dependencies=[Depends(control_rate_limiter.check)],
)
def add_allowlist_ip(payload: AllowlistAddRequest) -> AllowlistEntry:
    """Add a validated trusted IP to the allowlist and record an audit entry."""
    valid_ip = validate_ip_address(payload.ip)
    safe_note = sanitize_snippet(payload.note, max_len=160) or "Trusted host"
    entry = add_to_allowlist(valid_ip, safe_note)
    insert_audit_log(
        actor="analyst",
        action="allowlist_add",
        target=valid_ip,
        details=f"Added trusted IP {valid_ip} to allowlist ({safe_note}).",
    )
    return AllowlistEntry(**entry)


@router.delete(
    "/allowlist/{ip}",
    dependencies=[Depends(control_rate_limiter.check)],
)
def delete_allowlist_ip(ip: str) -> dict:
    """Remove a validated IP from the allowlist and record an audit entry."""
    valid_ip = validate_ip_address(ip)
    removed = remove_from_allowlist(valid_ip)
    if removed:
        insert_audit_log(
            actor="analyst",
            action="allowlist_remove",
            target=valid_ip,
            details=f"Removed {valid_ip} from trusted allowlist.",
        )
    return {"ip": valid_ip, "removed": removed}


@router.get("/settings/rules")
def get_rule_config() -> dict:
    """Return the active rule threshold configuration dict."""
    return engine.rules.config


@router.put(
    "/settings/rules",
    dependencies=[Depends(control_rate_limiter.check)],
)
def update_rule_config(payload: RuleThresholdsUpdate) -> dict:
    """Update selected rule thresholds live with bounds validation and audit logging."""
    cfg = engine.rules.config
    changes: list[str] = []

    if payload.brute_force_min_failed is not None:
        cfg["brute_force"]["min_failed_logins"] = payload.brute_force_min_failed
        changes.append(f"brute_force.min_failed_logins={payload.brute_force_min_failed}")
    if payload.port_scan_min_ports is not None:
        cfg["port_scan"]["min_distinct_ports"] = payload.port_scan_min_ports
        changes.append(f"port_scan.min_distinct_ports={payload.port_scan_min_ports}")
    if payload.dos_min_requests_per_src is not None:
        cfg["dos_flood"]["min_requests_per_src"] = payload.dos_min_requests_per_src
        changes.append(f"dos_flood.min_requests_per_src={payload.dos_min_requests_per_src}")
    if payload.data_exfil_bytes_threshold is not None:
        cfg["data_exfil"]["bytes_out_threshold"] = payload.data_exfil_bytes_threshold
        changes.append(f"data_exfil.bytes_out_threshold={payload.data_exfil_bytes_threshold}")
    if payload.data_exfil_cumulative_threshold is not None:
        cfg["data_exfil"]["cumulative_bytes_threshold"] = payload.data_exfil_cumulative_threshold
        changes.append(f"data_exfil.cumulative_bytes_threshold={payload.data_exfil_cumulative_threshold}")
    if payload.dns_min_label_length is not None:
        cfg["dns_tunneling"]["min_label_length"] = payload.dns_min_label_length
        changes.append(f"dns_tunneling.min_label_length={payload.dns_min_label_length}")
    if payload.c2_min_connections is not None:
        cfg["c2_beaconing"]["min_connections"] = payload.c2_min_connections
        changes.append(f"c2_beaconing.min_connections={payload.c2_min_connections}")

    if changes:
        insert_audit_log(
            actor="analyst",
            action="update_rules",
            target="RULE_CONFIG",
            details=f"Updated rule thresholds live: {', '.join(changes)}.",
        )

    return cfg


@router.get("/intel/{ip}", response_model=ThreatIntel)
def get_threat_intel(ip: str) -> ThreatIntel:
    """Return offline synthetic threat-intelligence enrichment for an IP."""
    valid_ip = validate_ip_address(ip)
    return ThreatIntel(**enrich_ip(valid_ip))

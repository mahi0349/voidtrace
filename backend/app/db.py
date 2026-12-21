"""SQLite database initialization and helpers for VoidTrace.

Uses Python's built-in sqlite3 module for simplicity and zero extra deps.
The DB path defaults to voidtrace/data/voidtrace.db and can be overridden via
the VOIDTRACE_DB_PATH environment variable (e.g. when swapping to another path
or migrating to PostgreSQL in a production deployment).
"""

import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from app.models import (
    Alert,
    AlertStatus,
    AuditLogEntry,
    BlocklistEntry,
    Event,
    MitreMapping,
    RiskTimelinePoint,
    ScoreBreakdown,
    Severity,
    StatsResponse,
    TopSource,
)


DEFAULT_DB_PATH = (
    Path(__file__).resolve().parents[2] / "data" / "voidtrace.db"
)


def get_db_path() -> Path:
    """Resolve the SQLite file path from env or default repo location."""
    env_path = os.getenv("VOIDTRACE_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection with dict-like Row access and clean close."""
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Create events, alerts, and blocklist tables if they do not exist."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                event_type TEXT NOT NULL,
                bytes_in INTEGER NOT NULL,
                bytes_out INTEGER NOT NULL,
                status TEXT NOT NULL,
                username TEXT,
                payload_snippet TEXT,
                sim_label TEXT
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                score_breakdown_json TEXT NOT NULL,
                mitre_json TEXT NOT NULL,
                evidence_event_ids_json TEXT NOT NULL,
                explanation TEXT NOT NULL,
                recommended_actions_json TEXT NOT NULL,
                status TEXT NOT NULL
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS blocklist (
                ip TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                alert_id TEXT,
                blocked_at TEXT NOT NULL
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                alert_id TEXT,
                details TEXT NOT NULL
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS allowlist (
                ip TEXT PRIMARY KEY,
                note TEXT NOT NULL,
                added_at TEXT NOT NULL
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS alert_notes (
                id TEXT PRIMARY KEY,
                alert_id TEXT NOT NULL,
                author TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_alert_notes_alert_id ON alert_notes(alert_id)"
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS quarantine (
                sha256 TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                reason TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                quarantined_at TEXT NOT NULL
            )
            """
        )

        # Helpful indexes for dashboard queries
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at DESC)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp DESC)"
        )


def insert_event(event: Event) -> None:
    """Persist a single simulated Event into SQLite."""
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO events (
                id, timestamp, src_ip, dst_ip, dst_port, protocol,
                event_type, bytes_in, bytes_out, status,
                username, payload_snippet, sim_label
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.id,
                event.timestamp,
                event.src_ip,
                event.dst_ip,
                event.dst_port,
                event.protocol,
                event.event_type,
                event.bytes_in,
                event.bytes_out,
                event.status,
                event.username,
                event.payload_snippet,
                event.sim_label,
            ),
        )


def get_events(limit: int = 100) -> list[Event]:
    """Return the most recent events ordered newest-first."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp, src_ip, dst_ip, dst_port, protocol,
                   event_type, bytes_in, bytes_out, status,
                   username, payload_snippet, sim_label
            FROM events
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [Event(**dict(row)) for row in rows]


def get_events_by_ids(event_ids: list[str]) -> list[Event]:
    """Return matching Event records ordered chronologically (oldest first)."""
    if not event_ids:
        return []
    placeholders = ",".join("?" for _ in event_ids)
    with get_connection() as conn:
        rows = conn.execute(
            f"""
            SELECT id, timestamp, src_ip, dst_ip, dst_port, protocol,
                   event_type, bytes_in, bytes_out, status,
                   username, payload_snippet, sim_label
            FROM events
            WHERE id IN ({placeholders})
            ORDER BY timestamp ASC
            """,
            tuple(event_ids),
        ).fetchall()
    return [Event(**dict(row)) for row in rows]


def is_ip_blocked(ip: str) -> bool:
    """Return True if an IP is currently present in the simulated blocklist."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM blocklist WHERE ip = ? LIMIT 1",
            (ip,),
        ).fetchone()
    return row is not None


def _row_to_alert(row: sqlite3.Row) -> Alert:
    """Deserialize a SQLite alerts row into an Alert Pydantic model."""
    return Alert(
        id=row["id"],
        created_at=row["created_at"],
        src_ip=row["src_ip"],
        attack_type=row["attack_type"],
        severity=row["severity"],
        risk_score=int(row["risk_score"]),
        score_breakdown=ScoreBreakdown(**json.loads(row["score_breakdown_json"])),
        mitre=MitreMapping(**json.loads(row["mitre_json"])),
        evidence_event_ids=json.loads(row["evidence_event_ids_json"]),
        explanation=row["explanation"],
        recommended_actions=json.loads(row["recommended_actions_json"]),
        status=row["status"],
    )


def upsert_alert(alert: Alert) -> None:
    """Insert a new alert or update an existing merged alert by ID."""
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO alerts (
                id, created_at, src_ip, attack_type, severity, risk_score,
                score_breakdown_json, mitre_json, evidence_event_ids_json,
                explanation, recommended_actions_json, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert.id,
                alert.created_at,
                alert.src_ip,
                alert.attack_type,
                alert.severity,
                alert.risk_score,
                json.dumps(alert.score_breakdown.model_dump()),
                json.dumps(alert.mitre.model_dump()),
                json.dumps(alert.evidence_event_ids),
                alert.explanation,
                json.dumps(alert.recommended_actions),
                alert.status,
            ),
        )


def get_alerts(
    severity: Optional[Severity] = None,
    status: Optional[AlertStatus] = None,
    limit: int = 100,
) -> list[Alert]:
    """Return alerts filtered by optional severity and status, newest first."""
    clauses: list[str] = []
    params: list = []

    if severity is not None:
        clauses.append("severity = ?")
        params.append(severity)
    if status is not None:
        clauses.append("status = ?")
        params.append(status)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)

    with get_connection() as conn:
        rows = conn.execute(
            f"""
            SELECT id, created_at, src_ip, attack_type, severity, risk_score,
                   score_breakdown_json, mitre_json, evidence_event_ids_json,
                   explanation, recommended_actions_json, status
            FROM alerts
            {where_sql}
            ORDER BY created_at DESC
            LIMIT ?
            """,
            tuple(params),
        ).fetchall()

    return [_row_to_alert(row) for row in rows]


def get_alert_by_id(alert_id: str) -> Optional[Alert]:
    """Return a single alert by ID, or None if not found."""
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT id, created_at, src_ip, attack_type, severity, risk_score,
                   score_breakdown_json, mitre_json, evidence_event_ids_json,
                   explanation, recommended_actions_json, status
            FROM alerts
            WHERE id = ?
            LIMIT 1
            """,
            (alert_id,),
        ).fetchone()
    return _row_to_alert(row) if row else None


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def update_alert_status(alert_id: str, status: AlertStatus) -> Optional[Alert]:
    """Update status ('open'|'blocked'|'resolved') on an alert and return it."""
    with get_connection() as conn:
        conn.execute(
            "UPDATE alerts SET status = ? WHERE id = ?",
            (status, alert_id),
        )
    return get_alert_by_id(alert_id)


def add_to_blocklist(
    ip: str, reason: str, alert_id: Optional[str] = None
) -> BlocklistEntry:
    """Insert or replace an IP entry in the simulated blocklist table."""
    entry = BlocklistEntry(
        ip=ip,
        reason=reason,
        alert_id=alert_id,
        blocked_at=_utc_now_iso(),
    )
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO blocklist (ip, reason, alert_id, blocked_at)
            VALUES (?, ?, ?, ?)
            """,
            (entry.ip, entry.reason, entry.alert_id, entry.blocked_at),
        )
    return entry


def get_blocklist() -> list[BlocklistEntry]:
    """Return all currently blocked IPs ordered newest first."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT ip, reason, alert_id, blocked_at
            FROM blocklist
            ORDER BY blocked_at DESC
            """
        ).fetchall()
    return [BlocklistEntry(**dict(row)) for row in rows]


def remove_from_blocklist(ip: str) -> bool:
    """Delete an IP from the simulated blocklist; return True if it existed."""
    with get_connection() as conn:
        cursor = conn.execute("DELETE FROM blocklist WHERE ip = ?", (ip,))
        return cursor.rowcount > 0


def insert_audit_log(
    actor: str,
    action: str,
    target: str,
    details: str,
    alert_id: Optional[str] = None,
) -> AuditLogEntry:
    """Persist an immutable audit trail entry for simulated response actions."""
    entry = AuditLogEntry(
        id=f"aud-{uuid.uuid4().hex[:12]}",
        timestamp=_utc_now_iso(),
        actor=actor,
        action=action,
        target=target,
        alert_id=alert_id,
        details=details,
    )
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO audit_log (id, timestamp, actor, action, target, alert_id, details)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.id,
                entry.timestamp,
                entry.actor,
                entry.action,
                entry.target,
                entry.alert_id,
                entry.details,
            ),
        )
    return entry


def get_audit_logs(limit: int = 200) -> list[AuditLogEntry]:
    """Return audit log entries ordered newest first."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp, actor, action, target, alert_id, details
            FROM audit_log
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [AuditLogEntry(**dict(row)) for row in rows]


def reset_all_tables() -> None:
    """Clear events, alerts, blocklist, alert_notes, quarantine, and audit_log."""
    with get_connection() as conn:
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM blocklist")
        conn.execute("DELETE FROM alert_notes")
        conn.execute("DELETE FROM quarantine")
        conn.execute("DELETE FROM audit_log")


def prune_old_events(max_rows: int = 10_000) -> int:
    """Keep only the newest `max_rows` events to bound SQLite growth."""
    with get_connection() as conn:
        cursor = conn.execute(
            """
            DELETE FROM events
            WHERE id NOT IN (
                SELECT id FROM events ORDER BY timestamp DESC LIMIT ?
            )
            """,
            (max_rows,),
        )
        return cursor.rowcount


def get_alert_counts_by_ip() -> dict[str, int]:
    """Return historical alert counts grouped by source IP for warm startup."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT src_ip, COUNT(*) AS cnt FROM alerts GROUP BY src_ip"
        ).fetchall()
    return {row["src_ip"]: int(row["cnt"]) for row in rows}


def is_ip_allowlisted(ip: str) -> bool:
    """Return True if an IP is on the trusted allowlist."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM allowlist WHERE ip = ? LIMIT 1",
            (ip,),
        ).fetchone()
    return row is not None


def add_to_allowlist(ip: str, note: str = "Trusted host") -> dict:
    """Insert or replace a trusted IP in the allowlist table."""
    added_at = _utc_now_iso()
    with get_connection() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO allowlist (ip, note, added_at) VALUES (?, ?, ?)",
            (ip, note, added_at),
        )
    return {"ip": ip, "note": note, "added_at": added_at}


def get_allowlist() -> list[dict]:
    """Return all allowlisted trusted IPs ordered newest first."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT ip, note, added_at FROM allowlist ORDER BY added_at DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def add_to_quarantine(sha256: str, filename: str, reason: str, risk_score: int) -> dict:
    """Record a simulated quarantined artifact in SQLite."""
    entry = {
        "sha256": sha256,
        "filename": filename,
        "reason": reason,
        "risk_score": int(risk_score),
        "quarantined_at": _utc_now_iso(),
    }
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO quarantine (sha256, filename, reason, risk_score, quarantined_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (entry["sha256"], entry["filename"], entry["reason"], entry["risk_score"], entry["quarantined_at"]),
        )
    return entry


def get_quarantine() -> list[dict]:
    """Return all simulated quarantined files ordered newest first."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT sha256, filename, reason, risk_score, quarantined_at
            FROM quarantine
            ORDER BY quarantined_at DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def remove_from_quarantine(sha256: str) -> bool:
    """Remove an artifact from the simulated quarantine vault."""
    with get_connection() as conn:
        cursor = conn.execute("DELETE FROM quarantine WHERE sha256 = ?", (sha256,))
        return cursor.rowcount > 0


def get_quarantined_hashes() -> set[str]:
    """Return set of SHA-256 hashes currently in simulated quarantine."""
    with get_connection() as conn:
        rows = conn.execute("SELECT sha256 FROM quarantine").fetchall()
    return {row["sha256"] for row in rows}


def remove_from_allowlist(ip: str) -> bool:
    """Remove an IP from the allowlist; return True if it existed."""
    with get_connection() as conn:
        cursor = conn.execute("DELETE FROM allowlist WHERE ip = ?", (ip,))
        return cursor.rowcount > 0


def add_alert_note(alert_id: str, author: str, content: str) -> dict:
    """Insert a timestamped analyst investigation note for an alert."""
    note = {
        "id": f"note-{uuid.uuid4().hex[:10]}",
        "alert_id": alert_id,
        "author": author,
        "content": content,
        "created_at": _utc_now_iso(),
    }
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO alert_notes (id, alert_id, author, content, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (note["id"], note["alert_id"], note["author"], note["content"], note["created_at"]),
        )
    return note


def get_alert_notes(alert_id: str) -> list[dict]:
    """Return all analyst notes for an alert ordered chronologically."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, alert_id, author, content, created_at
            FROM alert_notes
            WHERE alert_id = ?
            ORDER BY created_at ASC
            """,
            (alert_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def add_to_quarantine(sha256: str, filename: str, reason: str, risk_score: int) -> dict:
    """Record a simulated quarantined artifact in SQLite."""
    entry = {
        "sha256": sha256,
        "filename": filename,
        "reason": reason,
        "risk_score": int(risk_score),
        "quarantined_at": _utc_now_iso(),
    }
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO quarantine (sha256, filename, reason, risk_score, quarantined_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (entry["sha256"], entry["filename"], entry["reason"], entry["risk_score"], entry["quarantined_at"]),
        )
    return entry


def get_quarantine() -> list[dict]:
    """Return all simulated quarantined files ordered newest first."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT sha256, filename, reason, risk_score, quarantined_at
            FROM quarantine
            ORDER BY quarantined_at DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def remove_from_quarantine(sha256: str) -> bool:
    """Remove an artifact from the simulated quarantine vault."""
    with get_connection() as conn:
        cursor = conn.execute("DELETE FROM quarantine WHERE sha256 = ?", (sha256,))
        return cursor.rowcount > 0


def get_quarantined_hashes() -> set[str]:
    """Return set of SHA-256 hashes currently in simulated quarantine."""
    with get_connection() as conn:
        rows = conn.execute("SELECT sha256 FROM quarantine").fetchall()
    return {row["sha256"] for row in rows}


def get_stats_data() -> StatsResponse:
    """Compute aggregate dashboard metrics from SQLite tables."""
    with get_connection() as conn:
        total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        open_alerts = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE status IN ('open', 'investigating')"
        ).fetchone()[0]
        blocked_ips = conn.execute("SELECT COUNT(*) FROM blocklist").fetchone()[0]

        severity_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for row in conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
        ).fetchall():
            if row["severity"] in severity_counts:
                severity_counts[row["severity"]] = row["cnt"]

        attack_type_counts = {
            row["attack_type"]: row["cnt"]
            for row in conn.execute(
                "SELECT attack_type, COUNT(*) AS cnt FROM alerts "
                "GROUP BY attack_type ORDER BY cnt DESC"
            ).fetchall()
        }

        top_sources = [
            TopSource(
                ip=row["src_ip"],
                alert_count=row["cnt"],
                max_risk=row["max_risk"],
            )
            for row in conn.execute(
                "SELECT src_ip, COUNT(*) AS cnt, MAX(risk_score) AS max_risk "
                "FROM alerts GROUP BY src_ip ORDER BY cnt DESC, max_risk DESC LIMIT 5"
            ).fetchall()
        ]

        # Group alerts into 1-minute buckets (last 15 active buckets).
        risk_rows = conn.execute(
            """
            SELECT substr(created_at, 1, 16) AS bucket,
                   AVG(risk_score) AS avg_risk,
                   MAX(risk_score) AS max_risk
            FROM alerts
            GROUP BY bucket
            ORDER BY bucket DESC
            LIMIT 15
            """
        ).fetchall()
        risk_timeline = [
            RiskTimelinePoint(
                t=f"{row['bucket']}Z",
                avg_risk=round(float(row["avg_risk"]), 1),
                max_risk=int(row["max_risk"]),
            )
            for row in reversed(risk_rows)
        ]

        # Group events into 1-minute buckets (last 15 active buckets).
        epm_rows = conn.execute(
            """
            SELECT substr(timestamp, 1, 16) AS bucket, COUNT(*) AS cnt
            FROM events
            GROUP BY bucket
            ORDER BY bucket DESC
            LIMIT 15
            """
        ).fetchall()
        events_per_minute = [
            {"t": f"{row['bucket']}Z", "count": int(row["cnt"])}
            for row in reversed(epm_rows)
        ]

        # Compute dynamic Network Security Posture Score (starts at 100, recovers on block/resolve)
        active_sev = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for row in conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM alerts "
            "WHERE status IN ('open', 'investigating') GROUP BY severity"
        ).fetchall():
            if row["severity"] in active_sev:
                active_sev[row["severity"]] = int(row["cnt"])

        penalty = (
            active_sev["critical"] * 20
            + active_sev["high"] * 12
            + active_sev["medium"] * 5
            + active_sev["low"] * 2
        )
        posture_score = max(0, min(100, 100 - penalty))
        if posture_score >= 85:
            posture_status = "healthy"
        elif posture_score >= 60:
            posture_status = "guarded"
        elif posture_score >= 35:
            posture_status = "degraded"
        else:
            posture_status = "critical"

    return StatsResponse(
        total_events=total_events,
        total_alerts=total_alerts,
        open_alerts=open_alerts,
        blocked_ips=blocked_ips,
        severity_counts=severity_counts,
        attack_type_counts=attack_type_counts,
        top_sources=top_sources,
        risk_timeline=risk_timeline,
        events_per_minute=events_per_minute,
        posture_score=posture_score,
        posture_status=posture_status,
    )

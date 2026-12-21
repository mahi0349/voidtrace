"""Pydantic models matching the VoidTrace EVENT, ALERT, and API contracts."""

from typing import Literal, Optional
from pydantic import BaseModel, Field


EventType = Literal["connection", "login_attempt", "http_request", "dns_query"]
EventStatus = Literal["success", "fail", "blocked"]
Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "investigating", "blocked", "resolved"]
Scenario = Literal[
    "normal",
    "brute_force",
    "port_scan",
    "dos_flood",
    "data_exfil",
    "web_attack",
    "mixed",
]


class Event(BaseModel):
    """Normalized network/auth event schema."""

    id: str
    timestamp: str  # ISO 8601 UTC timestamp
    src_ip: str
    dst_ip: str
    dst_port: int = Field(ge=0, le=65535)
    protocol: str
    event_type: EventType
    bytes_in: int = Field(ge=0)
    bytes_out: int = Field(ge=0)
    status: EventStatus
    username: Optional[str] = None
    payload_snippet: Optional[str] = None
    # Ground truth for demo/metrics ONLY; never read by detection logic.
    sim_label: Optional[str] = None


class ScoreBreakdown(BaseModel):
    """Explainable breakdown of the 0-100 risk score."""

    rule_points: int = Field(default=0, ge=0, le=100)
    anomaly_points: int = Field(default=0, ge=0, le=100)
    repetition_points: int = Field(default=0, ge=0, le=100)
    target_points: int = Field(default=0, ge=0, le=100)


class MitreMapping(BaseModel):
    """MITRE ATT&CK tactic and technique mapping."""

    tactic: str
    technique_id: str
    technique_name: str


class Alert(BaseModel):
    """Security alert schema produced by hybrid detection."""

    id: str
    created_at: str  # ISO 8601 UTC timestamp
    src_ip: str
    attack_type: str
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    score_breakdown: ScoreBreakdown
    mitre: MitreMapping
    evidence_event_ids: list[str] = Field(default_factory=list)
    explanation: str
    recommended_actions: list[str] = Field(default_factory=list)
    status: AlertStatus = "open"


class BlocklistEntry(BaseModel):
    """Simulated containment blocklist entry stored in SQLite."""

    ip: str
    reason: str
    alert_id: Optional[str] = None
    blocked_at: str  # ISO 8601 UTC timestamp


class SimulateStartRequest(BaseModel):
    """Request body for POST /api/simulate/start."""

    scenario: Scenario = "normal"
    intensity: int = Field(default=1, ge=1, le=5)


class SimulateStatusResponse(BaseModel):
    """Response body for simulation control endpoints."""

    running: bool
    scenario: Optional[Scenario] = None
    intensity: Optional[int] = None
    events_generated: int = 0
    note: str = ""


class RiskTimelinePoint(BaseModel):
    t: str
    avg_risk: float
    max_risk: int


class TopSource(BaseModel):
    ip: str
    alert_count: int = 0
    max_risk: int = 0


class StatsResponse(BaseModel):
    """Response body for GET /api/stats."""

    total_events: int = 0
    total_alerts: int = 0
    open_alerts: int = 0
    blocked_ips: int = 0
    severity_counts: dict[str, int] = Field(
        default_factory=lambda: {"low": 0, "medium": 0, "high": 0, "critical": 0}
    )
    attack_type_counts: dict[str, int] = Field(default_factory=dict)
    top_sources: list[TopSource] = Field(default_factory=list)
    risk_timeline: list[RiskTimelinePoint] = Field(default_factory=list)
    events_per_minute: list[dict] = Field(default_factory=list)
    posture_score: int = Field(default=100, ge=0, le=100)
    posture_status: str = "healthy"


class HealthResponse(BaseModel):
    """Response body for GET /api/health."""

    status: str = "ok"
    service: str = "voidtrace-backend"
    phase: int = 0
    gemini_enabled: bool = False


class AuditLogEntry(BaseModel):
    """Audit trail entry for every simulated response or settings action."""

    id: str
    timestamp: str
    actor: str
    action: str
    target: str
    alert_id: Optional[str] = None
    details: str


class AutoBlockSetting(BaseModel):
    """Toggle payload for automatic critical alert containment."""

    enabled: bool


class EventIngestRequest(BaseModel):
    """Batch ingestion payload for external sensor / JSONL replay events."""

    events: list[Event] = Field(min_length=1, max_length=200)


class EventIngestResponse(BaseModel):
    """Summary returned after ingesting a batch of events."""

    accepted: int
    blocked: int = 0
    allowlisted: int = 0
    alerts_triggered: int = 0
    alert_ids: list[str] = Field(default_factory=list)


class AllowlistEntry(BaseModel):
    """Trusted IP suppressed from alerting and auto-blocking."""

    ip: str
    note: str = "Trusted host"
    added_at: str


class AllowlistAddRequest(BaseModel):
    """Request body for POST /api/allowlist."""

    ip: str
    note: str = Field(default="Trusted internal host", max_length=200)


class RuleThresholdsUpdate(BaseModel):
    """Bounds-validated runtime rule threshold overrides."""

    brute_force_min_failed: Optional[int] = Field(default=None, ge=2, le=50)
    port_scan_min_ports: Optional[int] = Field(default=None, ge=3, le=100)
    dos_min_requests_per_src: Optional[int] = Field(default=None, ge=20, le=2000)
    data_exfil_bytes_threshold: Optional[int] = Field(default=None, ge=10_000, le=50_000_000)
    data_exfil_cumulative_threshold: Optional[int] = Field(default=None, ge=20_000, le=100_000_000)
    dns_min_label_length: Optional[int] = Field(default=None, ge=16, le=120)
    c2_min_connections: Optional[int] = Field(default=None, ge=3, le=50)


class AlertNote(BaseModel):
    """Timestamped analyst investigation note attached to an alert."""

    id: str
    alert_id: str
    author: str = "analyst"
    content: str
    created_at: str


class AlertNoteCreateRequest(BaseModel):
    """Request payload for POST /api/alerts/{id}/notes."""

    author: str = Field(default="analyst", min_length=1, max_length=60)
    content: str = Field(min_length=1, max_length=1000)


class ThreatIntel(BaseModel):
    """Offline synthetic threat-intelligence enrichment for an IP address."""

    ip: str
    is_internal: bool
    asn: str
    org: str
    country: str
    reputation: str
    badge: str
    confidence: int = Field(ge=0, le=100)
    synthetic: bool = True

"""Sandboxed Storage Threat Scanner & Simulated Quarantine router."""

import base64
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.db import (
    add_to_quarantine,
    get_quarantine,
    get_quarantined_hashes,
    insert_audit_log,
    remove_from_quarantine,
)
from app.scanner import list_staging_files, scan_bytes, scan_staging_directory
from app.security import control_rate_limiter, sanitize_snippet

router = APIRouter(prefix="/api/scanner", tags=["scanner"])

MAX_UPLOAD_BYTES = 1_000_000  # 1 MB safety cap


class UploadScanRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=180)
    content_base64: str = Field(min_length=1)


class QuarantineRequest(BaseModel):
    sha256: str = Field(min_length=16, max_length=64)
    filename: str = Field(min_length=1, max_length=180)
    reason: str = Field(default="Suspicious artifact detected", max_length=250)
    risk_score: int = Field(default=50, ge=0, le=100)


@router.get("/files")
def get_staged_files() -> list[dict]:
    """List harmless demo files inside the sandboxed staging directory."""
    return list_staging_files()


@router.post("/scan-staging", dependencies=[Depends(control_rate_limiter.check)])
def scan_staging() -> dict:
    """Scan all files in data/storage_sim/ using static entropy & signature rules."""
    q_hashes = get_quarantined_hashes()
    results = scan_staging_directory(quarantined_hashes=q_hashes)
    threats = sum(1 for r in results if r["risk_score"] >= 40)
    insert_audit_log(
        actor="analyst",
        action="scan_storage",
        target="data/storage_sim",
        details=f"Scanned {len(results)} staged artifacts; detected {threats} suspicious file(s).",
    )
    return {
        "scanned": len(results),
        "threats_found": threats,
        "results": results,
    }


@router.post("/scan-upload", dependencies=[Depends(control_rate_limiter.check)])
def scan_uploaded_file(payload: UploadScanRequest) -> dict:
    """Scan a user-dropped file in-memory (max 1 MB, never written or executed)."""
    try:
        raw = base64.b64decode(payload.content_base64, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 file content.") from exc

    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 1 MB static scan limit.")

    safe_name = sanitize_snippet(payload.filename, max_len=160) or "uploaded_artifact"
    q_hashes = get_quarantined_hashes()
    res = scan_bytes(
        filename=safe_name,
        data=raw,
        source="upload",
        quarantined_hashes=q_hashes,
    )
    insert_audit_log(
        actor="analyst",
        action="scan_upload",
        target=safe_name,
        details=f"Static scan on '{safe_name}' ({len(raw)} B): risk {res['risk_score']}/100 ({res['severity']}).",
    )
    return res


@router.get("/quarantine")
def list_quarantine() -> list[dict]:
    """Return all simulated quarantined artifacts."""
    return get_quarantine()


@router.post("/quarantine", dependencies=[Depends(control_rate_limiter.check)])
def quarantine_artifact(payload: QuarantineRequest) -> dict:
    """Move an artifact hash into the simulated SQLite quarantine vault."""
    safe_name = sanitize_snippet(payload.filename, max_len=160) or "artifact"
    safe_reason = sanitize_snippet(payload.reason, max_len=240) or "Suspicious artifact"
    entry = add_to_quarantine(
        sha256=payload.sha256.strip().lower(),
        filename=safe_name,
        reason=safe_reason,
        risk_score=payload.risk_score,
    )
    insert_audit_log(
        actor="analyst",
        action="quarantine_file",
        target=safe_name,
        details=f"Simulated quarantine applied to '{safe_name}' (sha256={entry['sha256'][:12]}..., risk={entry['risk_score']}).",
    )
    return entry


@router.delete("/quarantine/{sha256}", dependencies=[Depends(control_rate_limiter.check)])
def restore_from_quarantine(sha256: str) -> dict:
    """Restore an artifact from the simulated quarantine vault."""
    clean_hash = sha256.strip().lower()
    removed = remove_from_quarantine(clean_hash)
    if removed:
        insert_audit_log(
            actor="analyst",
            action="restore_file",
            target=clean_hash[:16],
            details=f"Restored artifact sha256={clean_hash[:12]}... from simulated quarantine.",
        )
    return {"sha256": clean_hash, "removed": removed}


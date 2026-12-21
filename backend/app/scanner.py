"""Safe, sandboxed static Storage & Artifact Threat Scanner for VoidTrace.

SAFETY NOTICE:
- NEVER scans real OS drives, system folders, or personal directories.
- Scans ONLY:
  1. The sandboxed demo staging directory (`voidtrace/data/storage_sim/`), seeded
     with harmless synthetic test artifacts, and
  2. Explicit files uploaded by the user in the browser (in-memory static scan,
     never executed or written to disk).
"""

import hashlib
import math
import re
from collections import Counter
from pathlib import Path

from app.detection.scoring import score_to_severity

STAGING_DIR = Path(__file__).resolve().parents[2] / "data" / "storage_sim"

# Harmless synthetic test files seeded into data/storage_sim/ for safe demos.
SEED_ARTIFACTS: dict[str, str] = {
    "app_config_clean.json": (
        '{\n  "service": "voidtrace-demo",\n  "mode": "simulation",\n'
        '  "retention_days": 30,\n  "telemetry_enabled": true\n}\n'
    ),
    "monthly_report.txt": (
        "VoidTrace Monthly Security Summary (Synthetic)\n"
        "All internal servers healthy. Zero unauthorized access observed.\n"
    ),
    "invoice.pdf.ps1": (
        "# Harmless simulated obfuscated PowerShell test artifact\n"
        "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand "
        "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA\n"
    ),
    "legacy_upload.php.txt": (
        "<?php\n"
        "// Harmless simulated webshell signature for static scanner demo\n"
        "if (isset($_GET['cmd'])) { eval(base64_decode($_GET['cmd'])); }\n"
        "?>\n"
    ),
    "backup_leaked_key.env.txt": (
        "# Harmless synthetic secret-leak demo file\n"
        "APP_ENV=staging\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "SYNTHETIC_DEMO_KEY_NOT_REAL_DO_NOT_USE\n"
        "-----END RSA PRIVATE KEY-----\n"
    ),
}

# Static YARA-style signature rules (name, regex, points, mitre_id, mitre_name)
STATIC_SIGNATURES: list[tuple[str, re.Pattern[str], int, str, str]] = [
    (
        "Webshell / Dynamic Eval Signature",
        re.compile(r"(eval\s*\(\s*base64_decode|system\s*\(\s*\$_(GET|POST|REQUEST)|shell_exec\s*\()", re.IGNORECASE),
        55,
        "T1505.003",
        "Server Software Component: Web Shell",
    ),
    (
        "Encoded PowerShell Execution",
        re.compile(r"(powershell(\.exe)?.*(-encodedcommand|-enc\b)|-windowstyle\s+hidden)", re.IGNORECASE),
        50,
        "T1059.001",
        "Command and Scripting Interpreter: PowerShell",
    ),
    (
        "Reverse Shell Pattern",
        re.compile(r"(bash\s+-i\s+>&\s*/dev/tcp|nc\s+-e\s+/bin/(sh|bash)|mkfifo\s+/tmp/)", re.IGNORECASE),
        60,
        "T1059.004",
        "Command and Scripting Interpreter: Unix Shell",
    ),
    (
        "Exposed Private Key / Secret Header",
        re.compile(r"(-----BEGIN\s+(RSA|EC|OPENSSH|PGP)?\s*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35})", re.IGNORECASE),
        45,
        "T1552.001",
        "Unsecured Credentials: Credentials In Files",
    ),
    (
        "Embedded Web Attack Payload",
        re.compile(r"(<\s*script\b|union\s+select\b|\.\./\.\./etc/passwd)", re.IGNORECASE),
        35,
        "T1190",
        "Exploit Public-Facing Application",
    ),
]

DOUBLE_EXT_RE = re.compile(r"\.(pdf|docx?|xlsx?|png|jpg)\.(exe|ps1|bat|cmd|vbs|sh|js)$", re.IGNORECASE)


def ensure_staging_dir() -> Path:
    """Create data/storage_sim/ and seed harmless demo files if empty."""
    STAGING_DIR.mkdir(parents=True, exist_ok=True)
    existing = list(STAGING_DIR.iterdir())
    if not existing:
        for fname, content in SEED_ARTIFACTS.items():
            (STAGING_DIR / fname).write_text(content, encoding="utf-8")
    return STAGING_DIR


def _shannon_entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def scan_bytes(
    filename: str,
    data: bytes,
    source: str = "staging",
    quarantined_hashes: set[str] | None = None,
) -> dict:
    """Run safe, static threat analysis on raw bytes without executing anything."""
    sha256 = hashlib.sha256(data).hexdigest()
    entropy = round(_shannon_entropy_bytes(data), 3)
    text = data.decode("utf-8", errors="ignore")

    findings: list[str] = []
    mitre_hits: list[dict] = []
    risk_points = 0

    # 1. Double-extension masquerading check
    if DOUBLE_EXT_RE.search(filename):
        risk_points += 35
        findings.append("Suspicious double file extension (masquerading)")
        mitre_hits.append({"technique_id": "T1036.007", "technique_name": "Masquerading: Double File Extension"})

    # 2. High Shannon entropy check (packed/encrypted/obfuscated content)
    if len(data) >= 64 and entropy >= 7.2:
        risk_points += 30
        findings.append(f"High Shannon entropy ({entropy:.2f} bits/byte — possible packed/obfuscated payload)")
        mitre_hits.append({"technique_id": "T1027", "technique_name": "Obfuscated Files or Information"})

    # 3. Static YARA-style signature checks
    for label, pattern, pts, tid, tname in STATIC_SIGNATURES:
        if pattern.search(text):
            risk_points += pts
            findings.append(label)
            mitre_hits.append({"technique_id": tid, "technique_name": tname})

    risk_score = max(0, min(100, risk_points))
    severity = score_to_severity(risk_score)
    is_quarantined = bool(quarantined_hashes and sha256 in quarantined_hashes)

    primary_mitre = (
        mitre_hits[0]
        if mitre_hits
        else {"technique_id": "CLEAN", "technique_name": "No Threat Signatures Matched"}
    )

    return {
        "filename": filename,
        "source": source,
        "size_bytes": len(data),
        "sha256": sha256,
        "entropy": entropy,
        "risk_score": risk_score,
        "severity": severity,
        "status": "quarantined" if is_quarantined else ("threat" if risk_score >= 40 else "clean"),
        "findings": findings if findings else ["No malicious signatures or secret leaks detected."],
        "mitre": primary_mitre,
    }


def list_staging_files() -> list[dict]:
    """List files in the sandboxed staging directory."""
    d = ensure_staging_dir()
    items = []
    for p in sorted(d.iterdir()):
        if p.is_file():
            items.append({"filename": p.name, "size_bytes": p.stat().st_size})
    return items


def scan_staging_directory(quarantined_hashes: set[str] | None = None) -> list[dict]:
    """Scan all files inside data/storage_sim/ safely."""
    d = ensure_staging_dir()
    results = []
    for p in sorted(d.iterdir()):
        if p.is_file():
            results.append(
                scan_bytes(
                    filename=p.name,
                    data=p.read_bytes(),
                    source="staging",
                    quarantined_hashes=quarantined_hashes,
                )
            )
    results.sort(key=lambda r: r["risk_score"], reverse=True)
    return results


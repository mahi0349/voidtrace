"""Replay a synthetic JSONL event file into VoidTrace POST /api/events/ingest.

Usage:
  backend\\.venv\\Scripts\\python.exe scripts\\replay_jsonl.py data\\sample_events.jsonl
"""

import argparse
import json
import urllib.request
from pathlib import Path


def replay(path: Path, api_url: str, batch_size: int = 50) -> None:
    events = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            events.append(json.loads(line))

    total_accepted = total_blocked = total_alerts = 0
    for i in range(0, len(events), batch_size):
        chunk = events[i : i + batch_size]
        body = json.dumps({"events": chunk}).encode("utf-8")
        req = urllib.request.Request(
            f"{api_url.rstrip('/')}/api/events/ingest",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read().decode("utf-8"))
        total_accepted += result["accepted"]
        total_blocked += result["blocked"]
        total_alerts += result["alerts_triggered"]
        print(
            f"Batch {i // batch_size + 1}: accepted={result['accepted']} "
            f"blocked={result['blocked']} alerts={result['alerts_triggered']}"
        )

    print(
        f"Done! total_accepted={total_accepted} total_blocked={total_blocked} "
        f"total_alerts={total_alerts}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay JSONL events into VoidTrace.")
    parser.add_argument("file", type=Path, help="Path to JSONL event file")
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="Backend base URL")
    parser.add_argument("--batch-size", type=int, default=50, help="Events per POST batch")
    args = parser.parse_args()
    replay(args.file, args.url, args.batch_size)


if __name__ == "__main__":
    main()

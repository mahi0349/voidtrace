"""Lightweight security helpers for VoidTrace control endpoints.

Includes:
- In-memory sliding-window rate limiter (zero external dependencies)
- Strict IP address validation helper
- Control-character / snippet sanitization for untrusted display text
"""

import ipaddress
import re
import time
from collections import deque
from threading import Lock

from fastapi import HTTPException, Request

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def sanitize_snippet(text: str | None, max_len: int = 120) -> str:
    """Strip control characters and bound length for safe display and prompt quoting."""
    if not text:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", str(text)).strip()
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "..."
    return cleaned


def validate_ip_address(ip: str) -> str:
    """Validate that `ip` is a well-formed IPv4 or IPv6 address."""
    candidate = ip.strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid IP address format: '{ip}'.",
        ) from exc


class RateLimiter:
    """Simple per-client IP sliding-window rate limiter for control endpoints."""

    def __init__(self, max_requests: int = 30, window_sec: float = 10.0) -> None:
        self.max_requests = max_requests
        self.window_sec = window_sec
        self._hits: dict[str, deque[float]] = {}
        self._lock = Lock()

    def check(self, request: Request) -> None:
        client = request.client.host if request.client else "unknown"
        now = time.monotonic()
        cutoff = now - self.window_sec

        with self._lock:
            # Keep memory bounded if many distinct clients connect.
            if len(self._hits) > 1000:
                self._hits.clear()
            bucket = self._hits.setdefault(client, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                raise HTTPException(
                    status_code=429,
                    detail="Rate limit exceeded on control endpoint. Please wait a few seconds.",
                )
            bucket.append(now)


# Shared limiter for state-changing simulation, containment, and reset endpoints.
control_rate_limiter = RateLimiter(max_requests=30, window_sec=10.0)

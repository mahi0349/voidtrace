"""Async synthetic network traffic simulator for VoidTrace.

SAFETY NOTICE:
- Generates 100% synthetic events in-memory and writes them to local SQLite.
- Uses ONLY private (10.0.0.0/24) and RFC 5737 documentation/TEST-NET ranges
  (203.0.113.0/24, 198.51.100.0/24).
- Never scans, sniffs, or sends packets to any real network or host.
- Every event carries `sim_label` for demo/metrics ONLY; detection ignores it.
"""

import asyncio
import ipaddress
import random
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import AsyncIterator, Optional

from app.db import (
    get_stats_data,
    insert_event,
    is_ip_allowlisted,
    is_ip_blocked,
    prune_old_events,
)
from app.detection import process_event
from app.models import Event, Scenario, SimulateStatusResponse
from app.stream import ws_manager

# Safe address pools (RFC 1918 private + RFC 5737 TEST-NET-2 / TEST-NET-3).
INTERNAL_HOSTS = [f"10.0.0.{i}" for i in range(10, 30)]  # 20 internal hosts
INTERNAL_SERVERS = {
    "dns": "10.0.0.2",
    "web": "10.0.0.5",
    "db": "10.0.0.8",
    "ssh": "10.0.0.12",
    "api": "10.0.0.15",
}
EXTERNAL_NORMAL_IPS = [f"198.51.100.{i}" for i in range(10, 120)]
EXTERNAL_ATTACKER_IPS = [f"203.0.113.{i}" for i in range(10, 90)]

# Allowed safe ranges: RFC 1918 private + RFC 5737 documentation/TEST-NET blocks.
SAFE_SIMULATION_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def assert_safe_ip_pools() -> None:
    """Startup safety assertion: simulator IPs must stay strictly private/TEST-NET."""
    all_ips = (
        INTERNAL_HOSTS
        + list(INTERNAL_SERVERS.values())
        + EXTERNAL_NORMAL_IPS
        + EXTERNAL_ATTACKER_IPS
    )
    for ip_str in all_ips:
        addr = ipaddress.ip_address(ip_str)
        if not any(addr in net for net in SAFE_SIMULATION_NETWORKS):
            raise RuntimeError(
                f"SAFETY VIOLATION: Simulator IP '{ip_str}' is outside allowed "
                "RFC 1918 / RFC 5737 documentation ranges."
            )

COMMON_USERNAMES = ["admin", "root", "ubuntu", "dev", "ops", "backup", "service"]
NORMAL_USERNAMES = ["alice", "bob", "carol", "dave", "eve", "frank", "grace"]
NORMAL_PATHS = [
    "GET / HTTP/1.1",
    "GET /api/health HTTP/1.1",
    "GET /assets/app.js HTTP/1.1",
    "GET /dashboard HTTP/1.1",
    "POST /api/reports HTTP/1.1",
    "GET /docs HTTP/1.1",
]
DNS_QUERIES = [
    "portal.internal.local",
    "updates.example.test",
    "cdn.example.net",
    "auth.internal.local",
    "metrics.example.org",
]
# Harmless signature-style strings strictly for simulated web attack events.
WEB_ATTACK_PAYLOADS = [
    "GET /login?user=' OR 1=1-- HTTP/1.1",
    "GET /search?q=<script>alert(1)</script> HTTP/1.1",
    "GET /files?path=../../etc/passwd HTTP/1.1",
    "GET /items?id=1 UNION SELECT username,password FROM users-- HTTP/1.1",
    "POST /comment body=<img src=x onerror=alert(1)> HTTP/1.1",
    "GET /download?file=../../../windows/win.ini HTTP/1.1",
]

# Seconds between emitted events for intensity levels 1..5.
INTENSITY_DELAY_SEC = {
    1: 0.70,
    2: 0.38,
    3: 0.20,
    4: 0.11,
    5: 0.06,
}

ATTACK_SCENARIOS: tuple[Scenario, ...] = (
    "brute_force",
    "port_scan",
    "dos_flood",
    "data_exfil",
    "web_attack",
)


def _utc_now_iso() -> str:
    """Return current UTC time as ISO-8601 string with trailing Z."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _new_event(**kwargs) -> Event:
    """Build an Event with a unique id and current UTC timestamp."""
    return Event(
        id=f"evt-{uuid.uuid4().hex[:12]}",
        timestamp=_utc_now_iso(),
        **kwargs,
    )


def _make_normal_event() -> Event:
    """Create a single realistic baseline internal/external event."""
    roll = random.random()

    if roll < 0.40:
        # Normal web traffic
        return _new_event(
            src_ip=random.choice(INTERNAL_HOSTS),
            dst_ip=INTERNAL_SERVERS["web"],
            dst_port=random.choice([80, 443]),
            protocol="TCP",
            event_type="http_request",
            bytes_in=random.randint(180, 1400),
            bytes_out=random.randint(400, 12000),
            status="success" if random.random() < 0.96 else "fail",
            username=None,
            payload_snippet=random.choice(NORMAL_PATHS),
            sim_label="normal",
        )
    if roll < 0.65:
        # Normal DNS lookup
        return _new_event(
            src_ip=random.choice(INTERNAL_HOSTS),
            dst_ip=INTERNAL_SERVERS["dns"],
            dst_port=53,
            protocol="UDP",
            event_type="dns_query",
            bytes_in=random.randint(60, 140),
            bytes_out=random.randint(90, 320),
            status="success",
            username=None,
            payload_snippet=random.choice(DNS_QUERIES),
            sim_label="normal",
        )
    if roll < 0.85:
        # Normal SSH or DB connection
        is_ssh = random.random() < 0.45
        return _new_event(
            src_ip=random.choice(INTERNAL_HOSTS),
            dst_ip=INTERNAL_SERVERS["ssh"] if is_ssh else INTERNAL_SERVERS["db"],
            dst_port=22 if is_ssh else 5432,
            protocol="TCP",
            event_type="connection",
            bytes_in=random.randint(300, 4500),
            bytes_out=random.randint(300, 9500),
            status="success",
            username=None,
            payload_snippet=None,
            sim_label="normal",
        )
    # Normal login attempt (mostly successful)
    return _new_event(
        src_ip=random.choice(INTERNAL_HOSTS),
        dst_ip=random.choice([INTERNAL_SERVERS["ssh"], INTERNAL_SERVERS["web"]]),
        dst_port=random.choice([22, 443]),
        protocol="TCP",
        event_type="login_attempt",
        bytes_in=random.randint(180, 600),
        bytes_out=random.randint(220, 900),
        status="success" if random.random() < 0.90 else "fail",
        username=random.choice(NORMAL_USERNAMES),
        payload_snippet=None,
        sim_label="normal",
    )


def _make_brute_force_event(attacker_ip: str, attempt_idx: int, burst_len: int) -> Event:
    """Rapid failed SSH/web logins, occasionally succeeding on the final attempt."""
    is_ssh = random.random() < 0.70
    final_success = attempt_idx == burst_len and random.random() < 0.25
    return _new_event(
        src_ip=attacker_ip,
        dst_ip=INTERNAL_SERVERS["ssh"] if is_ssh else INTERNAL_SERVERS["web"],
        dst_port=22 if is_ssh else 443,
        protocol="TCP",
        event_type="login_attempt",
        bytes_in=random.randint(140, 380),
        bytes_out=random.randint(120, 340),
        status="success" if final_success else "fail",
        username=random.choice(COMMON_USERNAMES),
        payload_snippet="ssh auth password" if is_ssh else "POST /api/login",
        sim_label="brute_force",
    )


def _make_port_scan_event(attacker_ip: str, target_ip: str, dst_port: int) -> Event:
    """Tiny probe connection against a swept destination port."""
    return _new_event(
        src_ip=attacker_ip,
        dst_ip=target_ip,
        dst_port=dst_port,
        protocol="TCP",
        event_type="connection",
        bytes_in=random.randint(40, 96),
        bytes_out=random.randint(0, 64),
        status="fail" if random.random() < 0.85 else "success",
        username=None,
        payload_snippet=None,
        sim_label="port_scan",
    )


def _make_dos_flood_event(sources: list[str], target_ip: str, target_port: int) -> Event:
    """High-rate HTTP/TCP flood event against a single target host."""
    return _new_event(
        src_ip=random.choice(sources),
        dst_ip=target_ip,
        dst_port=target_port,
        protocol="TCP",
        event_type="http_request" if target_port in (80, 443) else "connection",
        bytes_in=random.randint(800, 8000),
        bytes_out=random.randint(60, 450),
        status="fail" if random.random() < 0.45 else "success",
        username=None,
        payload_snippet="GET / HTTP/1.1" if target_port in (80, 443) else None,
        sim_label="dos_flood",
    )


def _make_data_exfil_event(insider_ip: str, exfil_dst: str) -> Event:
    """Large outbound transfer from an internal host to an external TEST-NET IP."""
    return _new_event(
        src_ip=insider_ip,
        dst_ip=exfil_dst,
        dst_port=random.choice([443, 8443, 9000]),
        protocol="TCP",
        event_type="connection",
        bytes_in=random.randint(200, 1200),
        bytes_out=random.randint(250_000, 2_500_000),
        status="success",
        username=None,
        payload_snippet="large outbound transfer",
        sim_label="data_exfil",
    )


def _make_web_attack_event(attacker_ip: str) -> Event:
    """HTTP request containing a harmless SQLi/XSS/traversal string pattern."""
    return _new_event(
        src_ip=attacker_ip,
        dst_ip=INTERNAL_SERVERS["web"],
        dst_port=random.choice([80, 443]),
        protocol="TCP",
        event_type="http_request",
        bytes_in=random.randint(350, 1500),
        bytes_out=random.randint(200, 2800),
        status="fail" if random.random() < 0.65 else "success",
        username=None,
        payload_snippet=random.choice(WEB_ATTACK_PAYLOADS),
        sim_label="web_attack",
    )


async def _scenario_stream(scenario: Scenario, intensity: int) -> AsyncIterator[Event]:
    """Async generator yielding synthetic events matching the chosen scenario."""
    base_delay = INTENSITY_DELAY_SEC[intensity]

    # Stateful helpers per scenario so attacks look cohesive (same source/target).
    brute_ip = random.choice(EXTERNAL_ATTACKER_IPS)
    brute_attempt = 0
    brute_burst = random.randint(10, 18)

    scan_ip = random.choice(EXTERNAL_ATTACKER_IPS)
    scan_targets = random.sample(INTERNAL_HOSTS, k=random.randint(1, 3))
    scan_ports = list(range(20, 1025))
    random.shuffle(scan_ports)
    scan_idx = 0

    dos_single = random.random() < 0.5
    dos_sources = (
        [random.choice(EXTERNAL_ATTACKER_IPS)]
        if dos_single
        else random.sample(EXTERNAL_ATTACKER_IPS, k=random.randint(6, 12))
    )
    dos_target = INTERNAL_SERVERS["web"]
    dos_port = 443

    exfil_host = random.choice(INTERNAL_HOSTS)
    exfil_dst = random.choice(EXTERNAL_NORMAL_IPS)

    web_attacker = random.choice(EXTERNAL_ATTACKER_IPS)

    # Mixed mode rotates between normal baseline and random attack bursts.
    mixed_attack: Optional[Scenario] = None
    mixed_remaining = 0

    while True:
        active = scenario
        delay = base_delay

        if scenario == "mixed":
            if mixed_remaining <= 0:
                if random.random() < 0.55:
                    mixed_attack = None
                    mixed_remaining = random.randint(4, 10)
                else:
                    mixed_attack = random.choice(ATTACK_SCENARIOS)
                    mixed_remaining = random.randint(6, 16)
                    # Rotate attackers between bursts for variety.
                    brute_ip = random.choice(EXTERNAL_ATTACKER_IPS)
                    brute_attempt = 0
                    scan_ip = random.choice(EXTERNAL_ATTACKER_IPS)
                    scan_targets = random.sample(INTERNAL_HOSTS, k=random.randint(1, 3))
                    exfil_host = random.choice(INTERNAL_HOSTS)
                    web_attacker = random.choice(EXTERNAL_ATTACKER_IPS)
            mixed_remaining -= 1
            active = mixed_attack or "normal"

        if active == "normal":
            yield _make_normal_event()

        elif active == "brute_force":
            brute_attempt += 1
            yield _make_brute_force_event(brute_ip, brute_attempt, brute_burst)
            if brute_attempt >= brute_burst:
                brute_attempt = 0
                brute_burst = random.randint(10, 18)
                # Occasionally shift to a new attacker IP after a burst.
                if random.random() < 0.35:
                    brute_ip = random.choice(EXTERNAL_ATTACKER_IPS)
            delay = max(0.03, base_delay * 0.55)

        elif active == "port_scan":
            port = scan_ports[scan_idx % len(scan_ports)]
            target = scan_targets[scan_idx % len(scan_targets)]
            scan_idx += 1
            yield _make_port_scan_event(scan_ip, target, port)
            delay = max(0.025, base_delay * 0.45)

        elif active == "dos_flood":
            yield _make_dos_flood_event(dos_sources, dos_target, dos_port)
            delay = max(0.015, base_delay * 0.25)

        elif active == "data_exfil":
            # Exfiltration happens in irregular large spikes amid normal noise.
            if random.random() < 0.45:
                yield _make_data_exfil_event(exfil_host, exfil_dst)
                delay = base_delay * random.uniform(0.6, 1.8)
            else:
                yield _make_normal_event()

        elif active == "web_attack":
            if random.random() < 0.75:
                yield _make_web_attack_event(web_attacker)
            else:
                yield _make_normal_event()
            delay = max(0.04, base_delay * 0.75)

        await asyncio.sleep(delay)


class TrafficSimulator:
    """Controls the background traffic simulation task and event pipeline."""

    def __init__(self, max_memory_events: int = 500) -> None:
        self._task: Optional[asyncio.Task] = None
        self._running = False
        self._scenario: Optional[Scenario] = None
        self._intensity: Optional[int] = None
        self._events_generated = 0
        self.recent_events: deque[Event] = deque(maxlen=max_memory_events)

    def status(self) -> SimulateStatusResponse:
        """Return a snapshot of the simulator's current runtime state."""
        note = (
            f"Simulating '{self._scenario}' at intensity {self._intensity} "
            f"(safe local traffic only)."
            if self._running
            else "Simulator is idle."
        )
        return SimulateStatusResponse(
            running=self._running,
            scenario=self._scenario,
            intensity=self._intensity,
            events_generated=self._events_generated,
            note=note,
        )

    async def start(self, scenario: Scenario, intensity: int) -> SimulateStatusResponse:
        """Start (or restart) the background traffic generator task."""
        if self._task is not None and not self._task.done():
            await self.stop()

        self._running = True
        self._scenario = scenario
        self._intensity = intensity
        self._events_generated = 0
        self._task = asyncio.create_task(self._run(scenario, intensity))
        return self.status()

    async def stop(self) -> SimulateStatusResponse:
        """Cancel the background task cleanly and push a final stats update."""
        task = self._task
        self._task = None
        self._running = False

        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

        await ws_manager.broadcast("stats", get_stats_data().model_dump())
        return self.status()

    async def _run(self, scenario: Scenario, intensity: int) -> None:
        """Main pipeline loop: generate -> blocklist check -> DB -> detect -> WS."""
        last_stats_push = 0.0
        try:
            async for event in _scenario_stream(scenario, intensity):
                # Allowlisted trusted IPs skip detection and containment.
                allowlisted = await asyncio.to_thread(is_ip_allowlisted, event.src_ip)
                blocked = False
                if not allowlisted:
                    blocked = await asyncio.to_thread(is_ip_blocked, event.src_ip)
                    if blocked:
                        event = event.model_copy(update={"status": "blocked"})

                await asyncio.to_thread(insert_event, event)
                self.recent_events.append(event)
                self._events_generated += 1

                if self._events_generated % 500 == 0:
                    await asyncio.to_thread(prune_old_events, 10_000)

                # Blocked or allowlisted events are persisted & visible but skip detection.
                alert = None
                if not blocked and not allowlisted:
                    alert = await asyncio.to_thread(process_event, event)

                await ws_manager.broadcast("event", event.model_dump())
                if alert is not None:
                    await ws_manager.broadcast("alert", alert.model_dump())

                now = time.monotonic()
                if now - last_stats_push >= 2.0:
                    last_stats_push = now
                    stats_snap = await asyncio.to_thread(get_stats_data)
                    await ws_manager.broadcast("stats", stats_snap.model_dump())
        except asyncio.CancelledError:
            raise
        finally:
            self._running = False


# Singleton simulator shared by the API routers and FastAPI lifespan hook.
simulator = TrafficSimulator()

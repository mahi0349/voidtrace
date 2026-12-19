"""Small WebSocket listener script to verify VoidTrace /ws/stream output.

Usage:
    python scripts/ws_listen.py
    python scripts/ws_listen.py --url ws://127.0.0.1:8000/ws/stream --max 10
"""

import argparse
import asyncio
import json

import websockets


async def listen(url: str, max_messages: int, timeout: float) -> None:
    """Connect to /ws/stream and print incoming JSON messages."""
    print(f"[ws_listen] Connecting to {url} ...")
    received = 0
    async with websockets.connect(url) as ws:
        print("[ws_listen] Connected. Waiting for messages (Ctrl+C to stop)...")
        while max_messages <= 0 or received < max_messages:
            raw = await asyncio.wait_for(ws.recv(), timeout=timeout)
            msg = json.loads(raw)
            msg_type = msg.get("type", "unknown")
            data = msg.get("data", {})
            received += 1

            if msg_type == "event":
                print(
                    f"[{received}] EVENT  {data.get('timestamp')} "
                    f"{data.get('src_ip')} -> {data.get('dst_ip')}:{data.get('dst_port')} "
                    f"{data.get('event_type')} status={data.get('status')} "
                    f"label={data.get('sim_label')} bytes_out={data.get('bytes_out')}"
                )
            elif msg_type == "alert":
                print(
                    f"[{received}] ALERT  {data.get('severity')} score={data.get('risk_score')} "
                    f"{data.get('src_ip')} {data.get('attack_type')}"
                )
            elif msg_type == "stats":
                print(
                    f"[{received}] STATS  events={data.get('total_events')} "
                    f"alerts={data.get('total_alerts')} blocked={data.get('blocked_ips')} "
                    f"epm_buckets={len(data.get('events_per_minute', []))}"
                )
            else:
                print(f"[{received}] {msg_type.upper()} {data}")

    print(f"[ws_listen] Done ({received} messages received).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Listen to VoidTrace WebSocket stream.")
    parser.add_argument(
        "--url",
        default="ws://127.0.0.1:8000/ws/stream",
        help="WebSocket endpoint URL",
    )
    parser.add_argument(
        "--max",
        type=int,
        default=15,
        dest="max_messages",
        help="Stop after N messages (0 = run until Ctrl+C)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Seconds to wait per message before timing out",
    )
    args = parser.parse_args()

    try:
        asyncio.run(listen(args.url, args.max_messages, args.timeout))
    except KeyboardInterrupt:
        print("\n[ws_listen] Interrupted by user.")


if __name__ == "__main__":
    main()

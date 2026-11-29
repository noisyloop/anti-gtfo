#!/usr/bin/env python3
"""anti-gtfo — passive BLE counter-surveillance scanner. Run: python main.py"""
from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

from config import find_config, load_config, write_default_config
from engine import Engine
from ui import UI

HINTS = {
    "linux": "Linux: needs BlueZ running and permission (try `sudo`, or setcap — see README).",
    "darwin": "macOS: allow Bluetooth for your terminal in System Settings > Privacy & Security.",
    "win32": "Windows: turn Bluetooth on and use a BLE-capable (4.0+) adapter.",
}


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="anti-gtfo", description=__doc__)
    p.add_argument("--config", help="path to JSON config (default: ./anti-gtfo.json or user config dir)")
    p.add_argument("--init-config", action="store_true", help="write a default ./anti-gtfo.json and exit")
    p.add_argument("--demo", action="store_true", help="simulated devices, no Bluetooth needed")
    p.add_argument("--wifi", action="store_true", help="also scan nearby Wi-Fi access points")
    p.add_argument("--wifi-only", action="store_true", help="scan Wi-Fi access points only (no Bluetooth)")
    p.add_argument("--passive", action="store_true", help="use bleak passive scanning (not supported everywhere)")
    p.add_argument("--adapter", help="Linux only: adapter name, e.g. hci1")
    p.add_argument("--close-rssi", type=float, help="lingering RSSI threshold in dBm (default -50)")
    p.add_argument("--linger-seconds", type=float, help="lingering time (default 120)")
    p.add_argument("--bell", action="store_true", help="ring the terminal bell on alerts")
    return p.parse_args(argv)


async def amain(engine: Engine, sources: list) -> None:
    ui = UI(engine, sources)

    async def ticker() -> None:
        while True:
            engine.tick(time.time())
            await asyncio.sleep(0.5)

    tasks = [*(asyncio.create_task(s.run(engine.ingest)) for s in sources),
             asyncio.create_task(ticker()), asyncio.create_task(ui.run())]
    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for t in pending:
        t.cancel()
    await asyncio.gather(*pending, return_exceptions=True)
    for t in done:
        t.result()  # surface errors


def main() -> int:
    args = parse_args()
    if args.init_config:
        write_default_config(Path("anti-gtfo.json"))
        print("wrote anti-gtfo.json")
        return 0

    cfg = load_config(find_config(args.config))
    if args.close_rssi is not None:
        cfg.linger_rssi = args.close_rssi
    if args.linger_seconds is not None:
        cfg.linger_seconds = args.linger_seconds
    if args.bell:
        cfg.bell = True
    if args.passive:
        cfg.scan_mode = "passive"

    sources: list = []
    if args.demo:
        from scanner.sim import DemoSource
        cfg.linger_seconds = min(cfg.linger_seconds, 20)  # make demo alerts appear quickly
        cfg.tracker_seconds = min(cfg.tracker_seconds, 20)
        cfg.follow_bin, cfg.follow_min_span, cfg.follow_min_env = 4, 20, 2
        sources.append(DemoSource())
    else:
        if not args.wifi_only:
            try:
                from scanner.ble import BleSource
            except ImportError:
                print("bleak is not installed: pip install -r requirements.txt", file=sys.stderr)
                return 1
            sources.append(BleSource(cfg.scan_mode, args.adapter))
        if args.wifi or args.wifi_only:
            from scanner.wifi import WifiSource
            sources.append(WifiSource())

    engine = Engine(cfg)
    try:
        asyncio.run(amain(engine, sources))
    except KeyboardInterrupt:
        pass
    n = len(engine.tracks)
    engine.tracks.clear()
    print(f"anti-gtfo: exited; {n} tracked fingerprints wiped from memory.")
    errors = [s for s in sources if s.error]
    if errors:
        for s in errors:
            print(f"{s.name} error: {s.error}")
        print(HINTS.get(sys.platform if sys.platform in HINTS else "linux", ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())

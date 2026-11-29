"""Wi-Fi source: polls the OS for nearby access points (SSID, BSSID, signal).

Uses the OS's own scan tool, so no monitor mode or root is needed:
  Linux   nmcli          macOS  airport -s (removed in macOS 14.4+)     Windows  netsh wlan
It sees *access points* (routers, hotspots, hidden-camera/IoT setup APs), not client devices.
Each AP becomes an Advert, so detectors, alerts and the UI work unchanged.
"""
from __future__ import annotations

import asyncio
import re
import shutil
import subprocess
import sys
import time
from typing import Callable

from models import Advert
from scanner.base import Source

AIRPORT = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
_MAC = r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}"


def pct_to_dbm(pct: float) -> int:
    return int(pct / 2 - 100)  # common approximation used by OS tools reporting a %


def parse_nmcli(text: str) -> list[tuple[str, str, int]]:
    out = []
    for line in text.splitlines():
        parts = re.split(r"(?<!\\):", line)
        if len(parts) < 3 or not parts[-1].strip().isdigit():
            continue
        out.append((parts[0].replace("\\:", ":"), ":".join(parts[1:-1]).replace("\\:", ":"),
                    pct_to_dbm(int(parts[-1]))))
    return out


def parse_netsh(text: str) -> list[tuple[str, str, int]]:
    out, ssid, bssid = [], "", None
    for line in text.splitlines():
        m = re.match(r"\s*SSID \d+\s*:\s*(.*)$", line)
        if m:
            ssid, bssid = m.group(1).strip(), None
            continue
        m = re.match(rf"\s*BSSID \d+\s*:\s*({_MAC})", line)
        if m:
            bssid = m.group(1)
            continue
        m = re.match(r"\s*Signal\s*:\s*(\d+)%", line)
        if m and bssid:
            out.append((bssid, ssid, pct_to_dbm(int(m.group(1)))))
    return out


def parse_airport(text: str) -> list[tuple[str, str, int]]:
    out = []
    for line in text.splitlines():
        m = re.match(rf"^\s*(.*?)\s+({_MAC})\s+(-\d+)\s", line)
        if m:
            out.append((m.group(2), m.group(1), int(m.group(3))))
    return out


def scan_once() -> list[tuple[str, str, int]]:
    """Return [(bssid, ssid, dbm)] or raise RuntimeError with a helpful message."""
    if sys.platform == "win32":
        cmd, parser = ["netsh", "wlan", "show", "networks", "mode=bssid"], parse_netsh
    elif sys.platform == "darwin":
        cmd, parser = [AIRPORT, "-s"], parse_airport
    else:
        if not shutil.which("nmcli"):
            raise RuntimeError("nmcli not found (install NetworkManager) — Wi-Fi scan unavailable")
        cmd = ["nmcli", "-t", "-f", "BSSID,SSID,SIGNAL", "dev", "wifi", "list", "--rescan", "yes"]
        parser = parse_nmcli
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"Wi-Fi scan failed: {e}")
    if r.returncode != 0 and not r.stdout.strip():
        raise RuntimeError((r.stderr or "Wi-Fi scan failed").strip()[:120])
    return parser(r.stdout)


class WifiSource(Source):
    name = "wifi"

    def __init__(self, interval: float = 6.0) -> None:
        self.interval = interval
        self.status = "starting"

    async def run(self, emit: Callable[[Advert], None]) -> None:
        while True:
            try:
                aps = await asyncio.to_thread(scan_once)
                now = time.time()
                for bssid, ssid, dbm in aps:
                    oui = bssid.lower().replace(":", "")[:6]
                    # fingerprint = SSID + vendor prefix, so a multi-AP network is one device
                    emit(Advert(now, "wifi:" + bssid.lower(), dbm, ssid or None, {}, (f"wifi-{oui}",)))
                self.status, self.error = f"scanning ({len(aps)} APs)", None
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.status, self.error = "error — retrying", str(e)
            await asyncio.sleep(self.interval)

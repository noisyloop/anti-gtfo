"""Passive BLE source built on bleak. Never connects, pairs, or writes.

Adverts are merged per address so a name that only appears in a scan response
still contributes to the fingerprint of the main advert.
"""
from __future__ import annotations

import asyncio
import sys
import time
from typing import Callable

from models import APPLE, Advert, merge_apple
from scanner.base import Source

MERGE_TTL_S = 600


class _Merged:
    __slots__ = ("mfr", "uuids", "sdata", "name", "seen")

    def __init__(self) -> None:
        self.mfr: dict[int, bytes] = {}
        self.uuids: set[str] = set()
        self.sdata: dict[str, bytes] = {}
        self.name: str | None = None
        self.seen = 0.0


class BleSource(Source):
    name = "ble"

    def __init__(self, mode: str = "active", adapter: str | None = None) -> None:
        self.mode, self.adapter = mode, adapter
        self._merged: dict[str, _Merged] = {}
        self._emit: Callable[[Advert], None] | None = None
        self.status = "starting"

    def _on_adv(self, device, adv) -> None:
        now = time.time()
        m = self._merged.get(device.address)
        if m is None:
            m = self._merged[device.address] = _Merged()
        for cid, payload in adv.manufacturer_data.items():
            m.mfr[cid] = merge_apple(m.mfr[cid], payload) if cid == APPLE and cid in m.mfr else payload
        m.uuids.update(adv.service_uuids)
        m.sdata.update(adv.service_data)
        m.name = adv.local_name or m.name or device.name
        m.seen = now
        if self._emit:
            self._emit(Advert(now, device.address, adv.rssi, m.name, dict(m.mfr),
                              tuple(m.uuids), dict(m.sdata)))

    def _scanner_kwargs(self) -> dict:
        kw: dict = {"scanning_mode": self.mode}
        if self.adapter and sys.platform.startswith("linux"):
            kw["adapter"] = self.adapter
        if self.mode == "passive" and sys.platform.startswith("linux"):
            from bleak.args.bluez import AdvertisementDataType, OrPattern
            # BlueZ passive scanning requires or_patterns; match common flag values.
            kw["bluez"] = {"or_patterns": [
                OrPattern(0, AdvertisementDataType.FLAGS, bytes([f]))
                for f in (0x02, 0x04, 0x05, 0x06, 0x1A, 0x1B)]}
        return kw

    async def run(self, emit: Callable[[Advert], None]) -> None:
        from bleak import BleakScanner
        self._emit = emit
        while True:
            try:
                scanner = BleakScanner(self._on_adv, **self._scanner_kwargs())
                async with scanner:
                    self.status, self.error = f"scanning ({self.mode})", None
                    while True:
                        await asyncio.sleep(10)
                        cutoff = time.time() - MERGE_TTL_S
                        self._merged = {a: m for a, m in self._merged.items() if m.seen > cutoff}
            except asyncio.CancelledError:
                raise
            except Exception as e:  # adapter off, permission denied, unplugged...
                self.status = "error — retrying"
                self.error = f"{type(e).__name__}: {e}"
                await asyncio.sleep(3)

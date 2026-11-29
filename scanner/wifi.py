"""v2 STUB: Wi-Fi source (probe requests / beacons).

Implement `run()` to emit `Advert`-like observations; detectors and the UI need
no changes. Wi-Fi needs monitor mode / platform-specific capture, so it lives
behind the same Source interface rather than in BLE code.
"""
from __future__ import annotations

from typing import Callable

from models import Advert
from scanner.base import Source


class WifiSource(Source):
    name = "wifi"

    async def run(self, emit: Callable[[Advert], None]) -> None:
        raise NotImplementedError("Wi-Fi scanning is planned for v2")

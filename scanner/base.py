"""Source interface: anything that produces Adverts (BLE now, Wi-Fi/ESP32 later)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Callable

from models import Advert


class Source(ABC):
    name: str = "source"
    status: str = "starting"   # shown in the UI header
    error: str | None = None   # shown in red if set

    @abstractmethod
    async def run(self, emit: Callable[[Advert], None]) -> None:
        """Run until cancelled, calling `emit(advert)` for each observation."""

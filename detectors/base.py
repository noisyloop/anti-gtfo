"""Detector interface. A detector looks at one Track and returns a Finding or None.
Detectors are source-agnostic: a future Wi-Fi source feeds the same Tracks."""
from __future__ import annotations

from abc import ABC, abstractmethod

from config import Config
from models import Finding, Track


class Detector(ABC):
    name: str

    @abstractmethod
    def evaluate(self, track: Track, now: float, cfg: Config) -> Finding | None: ...

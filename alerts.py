"""Alert dedupe + history. Fires once per (fingerprint, kind), again on escalation
or after the device has been quiet for a while."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Callable

from config import Config
from models import Finding, Level, Track

REARM_S = 120.0


@dataclass
class Alert:
    ts: float
    fp: str
    name: str
    level: Level
    kind: str
    title: str
    detail: str


class AlertManager:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.history: deque[Alert] = deque(maxlen=100)
        self.on_alert: Callable[[Alert], None] | None = None
        self._state: dict[tuple[str, str], tuple[Level, float]] = {}

    def process(self, t: Track, now: float) -> None:
        if t.ignored:
            return
        for f in t.findings.values():
            self._consider(t, f, now)

    def _consider(self, t: Track, f: Finding, now: float) -> None:
        key = (t.fp, f.detector)
        prev = self._state.get(key)
        fire = prev is None or f.level > prev[0] or now - prev[1] > REARM_S
        self._state[key] = (f.level if not prev or fire else prev[0], now)
        if not fire:
            return
        a = Alert(now, t.fp, t.name or f"[{t.fp}]", f.level, f.detector, f.title, "; ".join(f.reasons))
        self.history.append(a)
        if self.on_alert and self.cfg.bell and f.level >= self.cfg.bell_min_level:
            self.on_alert(a)

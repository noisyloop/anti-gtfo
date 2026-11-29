"""Unknown vendor + close + lingering."""
from __future__ import annotations

from config import Config
from detectors.base import Detector
from models import Finding, Level, Track

PRESENT_S = 15.0   # must have been heard this recently
HYSTERESIS_DB = 5.0
GRACE_S = 10.0     # tolerate brief dips out of range


class LingeringDetector(Detector):
    name = "linger"

    def evaluate(self, t: Track, now: float, cfg: Config) -> Finding | None:
        if not cfg.linger_enabled or t.ignored:
            return None
        if any(cfg.vendor_name(c) for c in t.manufacturer_ids):
            return None  # recognised vendor
        st = t.state.setdefault("linger", {"since": None, "away": None})
        if now - t.last_seen > PRESENT_S:
            st["since"] = st["away"] = None
            return None
        if t.rssi >= cfg.linger_rssi:
            st["away"] = None
            if st["since"] is None:
                st["since"] = now
        elif t.rssi < cfg.linger_rssi - HYSTERESIS_DB:
            if st["away"] is None:
                st["away"] = now
            elif now - st["away"] > GRACE_S:
                st["since"] = None
        if st["since"] is None:
            return None
        dur = now - st["since"]
        if dur < cfg.linger_seconds:
            return None
        level = (Level.STRONG if dur >= 4 * cfg.linger_seconds else
                 Level.LIKELY if dur >= 2 * cfg.linger_seconds else Level.POSSIBLE)
        return Finding(self.name, level, int(dur), "Unknown device lingering close",
                       [f"unrecognised vendor, within {cfg.linger_rssi:.0f} dBm for {dur / 60:.1f} min"])

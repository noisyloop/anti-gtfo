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
        tracker = t.cls is not None and t.cls.risk == "tracker"
        known = not tracker and (any(cfg.vendor_name(c) for c in t.manufacturer_ids) or t.cls is not None)
        if known:
            return None  # recognised vendor / classified device
        rssi_thr = cfg.tracker_rssi if tracker else cfg.linger_rssi
        secs = cfg.tracker_seconds if tracker else cfg.linger_seconds
        st = t.state.setdefault("linger", {"since": None, "away": None})
        if now - t.last_seen > PRESENT_S:
            st["since"] = st["away"] = None
            return None
        if t.rssi >= rssi_thr:
            st["away"] = None
            if st["since"] is None:
                st["since"] = now
        elif t.rssi < rssi_thr - HYSTERESIS_DB:
            if st["away"] is None:
                st["away"] = now
            elif now - st["away"] > GRACE_S:
                st["since"] = None
        if st["since"] is None:
            return None
        dur = now - st["since"]
        if dur < secs:
            return None
        level = (Level.STRONG if dur >= 4 * secs else
                 Level.LIKELY if dur >= 2 * secs else Level.POSSIBLE)
        return Finding(self.name, level, int(dur), "Tracker lingering close" if tracker else "Unknown device lingering close",
                       [f"{t.cls.label if tracker else 'unrecognised vendor'}, within {rssi_thr:.0f} dBm for {dur / 60:.1f} min"])

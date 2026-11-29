"""Following: a fingerprint that keeps reappearing across *different surroundings*.

"Surroundings" are location epochs, inferred from how much of the visible device
set changes between time bins (or marked manually with `n`). Memory only; no GPS.
"""
from __future__ import annotations

from config import Config
from detectors.base import Detector
from models import Finding, Level, Track

MIN_BINS_PER_EPOCH = 2


class FollowingDetector(Detector):
    name = "follow"

    def evaluate(self, t: Track, now: float, cfg: Config) -> Finding | None:
        if not cfg.follow_enabled or t.ignored:
            return None
        if now - t.last_seen > cfg.follow_bin * 3:
            return None  # not currently around
        if t.last_seen - t.first_seen < cfg.follow_min_span:
            return None
        if t.concurrent_addresses(now) >= cfg.follow_max_addr:
            return None  # crowd fingerprint (many identical devices), not one follower
        tracker = t.cls is not None and t.cls.risk == "tracker"
        need = cfg.tracker_follow_env if tracker else cfg.follow_min_env
        n = sum(1 for hits in t.epochs.values() if hits >= MIN_BINS_PER_EPOCH)
        if n < need:
            return None
        extra = n - need
        level = Level.STRONG if extra >= 2 else Level.LIKELY if extra >= 1 else Level.POSSIBLE
        return Finding(self.name, level, n, "Device following you",
                       [f"seen in {n} different surroundings over "
                        f"{(t.last_seen - t.first_seen) / 60:.0f} min"])

"""Smart-glasses signature scoring: manufacturer ID, service UUID, name, RSSI."""
from __future__ import annotations

from config import Config
from detectors.base import Detector
from models import Finding, Level, Track


class GlassesDetector(Detector):
    name = "glasses"

    def evaluate(self, t: Track, now: float, cfg: Config) -> Finding | None:
        if t.count < cfg.g_min_sightings:
            return None
        if t.name and any(rx.search(t.name) for rx in cfg.g_exclude):
            return None  # e.g. Meta Quest headset

        signals: dict[str, tuple[int, str]] = {}
        weak: tuple[int, str] | None = None  # "never alone" vendor match
        for cid in t.manufacturer_ids:
            sig = cfg.g_mfr.get(cid)
            if not sig:
                continue
            hit = (sig.weight, f"{sig.label} (0x{cid:04X})")
            if cid in cfg.g_never_alone:
                weak = hit
            elif hit[0] > signals.get("mfr", (0, ""))[0]:
                signals["mfr"] = hit
        for u in t.service_uuids:
            sig = cfg.g_uuid.get(u)
            if sig:
                signals["uuid"] = (sig.weight, f"{sig.label} (0x{u.upper()})")
        if t.name:
            for rx, sig in cfg.g_names:
                if rx.search(t.name):
                    signals["name"] = (sig.weight, f"name \u201c{t.name}\u201d ~ {sig.label}")
                    break
        # A never-alone vendor (Apple) only counts next to a different kind of signal.
        if weak and signals and "mfr" not in signals:
            signals["mfr"] = weak
        if not signals:
            return None

        score = sum(p for p, _ in signals.values())
        reasons = [r for _, r in signals.values()]
        th = cfg.g_thresholds
        if score >= th["possible"] and t.rssi >= cfg.g_boost_rssi:
            score += cfg.g_boost_points
            reasons.append(f"close ({t.rssi:.0f} dBm)")

        level = (Level.STRONG if score >= th["strong"] else
                 Level.LIKELY if score >= th["likely"] else
                 Level.POSSIBLE if score >= th["possible"] else Level.NONE)
        if level == Level.NONE:
            return None
        return Finding(self.name, level, score, f"Possible smart glasses ({level.label})", reasons)

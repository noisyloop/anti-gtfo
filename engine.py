"""Pipeline: adverts -> tracks (fingerprint, smoothing) -> detectors -> alerts.
All state is in memory and dies with the process."""
from __future__ import annotations

from collections import deque

from alerts import AlertManager
from config import Config
from detectors import default_detectors
from classify import classify
from models import APPLE, Advert, Track, apple_records, fingerprint, short_uuid


class EnvTracker:
    """Infers 'location epochs': a new epoch starts when the visible device set stops
    resembling the one from two bins ago (two, because the bin that straddles a move
    is a mix of old and new)."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.epoch = 0
        self.hist: deque[set[str]] = deque(maxlen=2)
        self.cur: set[str] = set()
        self.bin_start: float | None = None

    def seen(self, fp: str, now: float) -> None:
        if self.bin_start is None:
            self.bin_start = now
        self.cur.add(fp)

    def tick(self, now: float, tracks: dict[str, Track]) -> None:
        if self.bin_start is not None and now - self.bin_start >= self.cfg.follow_bin:
            self._close(now, tracks)

    def _close(self, now: float, tracks: dict[str, Track]) -> None:
        # Crowd fingerprints (many identical devices, e.g. all iPhones) say nothing about place.
        place = {fp for fp in self.cur
                 if fp not in tracks or tracks[fp].concurrent_addresses(now) < self.cfg.follow_max_addr}
        if (len(self.hist) == 2 and len(place) >= self.cfg.follow_min_devices
                and len(place & self.hist[0]) / len(place) < self.cfg.follow_overlap):
            self.epoch += 1
            self.hist.clear()
        self.hist.append(place)
        for fp in self.cur:
            t = tracks.get(fp)
            if t:
                t.epochs[self.epoch] = t.epochs.get(self.epoch, 0) + 1
        self.cur, self.bin_start = set(), now

    def new_location(self, now: float, tracks: dict[str, Track]) -> None:
        self._close(now, tracks)
        self.epoch += 1
        self.hist.clear()


class Engine:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.tracks: dict[str, Track] = {}
        self.detectors = default_detectors()
        self.alerts = AlertManager(cfg)
        self.env = EnvTracker(cfg)
        self.total_adverts = 0

    # -- ingest (called from the scanner callback; O(1)) ---------------------
    def ingest(self, ad: Advert) -> None:
        self.total_adverts += 1
        fp = fingerprint(ad, self.cfg.chatty)
        t = self.tracks.get(fp)
        if t is None:
            t = self.tracks[fp] = Track(fp, ad.ts, ad.ts)
        if ad.name and not t.name:
            t.name = ad.name
        t.manufacturer_ids = tuple(sorted(ad.manufacturer_data))
        t.service_uuids = tuple(sorted({short_uuid(u) for u in ad.service_uuids}))
        t.last_seen, t.rssi_raw = ad.ts, ad.rssi
        t.rssi_min, t.rssi_max = min(t.rssi_min or ad.rssi, ad.rssi), max(t.rssi_max, ad.rssi)
        t.mfr_data = ad.manufacturer_data
        if ad.service_data:
            t.service_data = {short_uuid(k): v for k, v in ad.service_data.items()}
        apple = ad.manufacturer_data.get(APPLE)
        t.apple_types = tuple(sorted(apple_records(apple))) if apple else ()
        key = (t.name, t.manufacturer_ids, t.service_uuids, t.apple_types,
               tuple((k, v[:1]) for k, v in t.service_data.items()))
        if key != t.sigkey:  # reclassify only when the device's shape changes
            t.sigkey = key
            t.cls = classify(t, self.cfg.rules)
        t.count += 1
        smoothed = t.kalman.update(ad.rssi, ad.ts)
        t.history.append((ad.ts, smoothed))
        t.addr_seen[ad.address] = ad.ts
        if len(t.addr_seen) > 16:
            t.addr_seen = {a: s for a, s in t.addr_seen.items() if ad.ts - s < 120}
        if not t.ignored and self.cfg.is_ignored(fp, t.name):
            t.ignored = True
        self.env.seen(fp, ad.ts)

    # -- periodic work ---------------------------------------------------------
    def tick(self, now: float) -> None:
        self.env.tick(now, self.tracks)
        for t in self.tracks.values():
            if now - t.last_seen > 90:
                continue
            found = {}
            for d in self.detectors:
                f = d.evaluate(t, now, self.cfg)
                if f:
                    found[d.name] = f
            t.findings = found
            self.alerts.process(t, now)
        self._prune(now)

    def _prune(self, now: float) -> None:
        if len(self.tracks) <= self.cfg.max_tracks and now - getattr(self, "_last_prune", 0) < 60:
            return
        self._last_prune = now
        keep = {fp: t for fp, t in self.tracks.items() if now - t.last_seen < self.cfg.retain_s}
        if len(keep) > self.cfg.max_tracks:
            newest = sorted(keep.values(), key=lambda t: t.last_seen, reverse=True)[: self.cfg.max_tracks]
            keep = {t.fp: t for t in newest}
        self.tracks = keep

    # -- user actions ---------------------------------------------------------
    def mark_new_location(self, now: float) -> None:
        self.env.new_location(now, self.tracks)

    def ignore(self, fp: str) -> None:
        t = self.tracks.get(fp)
        if t:
            t.ignored, t.findings = True, {}

    def active(self, now: float) -> list[Track]:
        w = self.cfg.display_window
        return [t for t in self.tracks.values() if now - t.last_seen <= w]

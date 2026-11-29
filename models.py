"""Core data types: adverts, fingerprints, per-device tracks, RSSI filtering."""
from __future__ import annotations

import hashlib
from collections import deque
from dataclasses import dataclass, field
from enum import IntEnum

_BASE_SUFFIX = "-0000-1000-8000-00805f9b34fb"


class Level(IntEnum):
    NONE = 0
    POSSIBLE = 1
    LIKELY = 2
    STRONG = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, s: str) -> "Level":
        return cls[str(s).strip().upper()]


def short_uuid(u: str) -> str:
    """Normalise a UUID: 16-bit Bluetooth-base UUIDs collapse to 4 hex chars."""
    u = u.lower().strip()
    if u.startswith("0x"):
        u = u[2:]
    if len(u) == 36 and u.startswith("0000") and u.endswith(_BASE_SUFFIX):
        return u[4:8]
    if len(u) == 8 and u.startswith("0000"):
        return u[4:]
    return u


@dataclass(slots=True)
class Advert:
    """One (merged) BLE advertisement observation. Source-agnostic."""

    ts: float
    address: str
    rssi: int
    name: str | None = None
    manufacturer_data: dict[int, bytes] = field(default_factory=dict)
    service_uuids: tuple[str, ...] = ()
    service_data: dict[str, bytes] = field(default_factory=dict)


APPLE = 0x004C
# Apple Continuity message types that define a device *class*, highest priority first.
_APPLE_CLASSES = ((0x12, "findmy"), (0x07, "pods"), (0x0B, "watch"), (0x09, "airplay"), (0x02, "ibeacon"))


def apple_records(payload: bytes) -> dict[int, bytes]:
    """Parse Apple's type/length/value chain into {type: record}."""
    out: dict[int, bytes] = {}
    i = 0
    while i + 2 <= len(payload):
        ln = payload[i + 1]
        if i + 2 + ln > len(payload):
            break
        out[payload[i]] = payload[i:i + 2 + ln]
        i += 2 + ln
    return out


def merge_apple(old: bytes, new: bytes) -> bytes:
    """Union of Continuity records seen from one address (devices alternate types)."""
    recs = apple_records(old)
    recs.update(apple_records(new))
    return b"".join(recs[k] for k in sorted(recs)) or new


def apple_class(types) -> str:
    for t, name in _APPLE_CLASSES:
        if t in types:
            return name
    return "dev"


def fingerprint(ad: Advert, chatty_manufacturers: frozenset[int] = frozenset()) -> str:
    """Stable ID from the advert payload shape — deliberately NOT the MAC.

    Parts: manufacturer ID (+ payload length & type byte), service UUIDs,
    service-data UUIDs, local name. "Chatty" vendors (e.g. Apple) change payload
    type advert-to-advert, so only their company ID is used.
    """
    parts: list[str] = []
    for cid in sorted(ad.manufacturer_data):
        if cid == APPLE:
            parts.append(f"m{cid:04x}:{apple_class(apple_records(ad.manufacturer_data[cid]))}")
        elif cid in chatty_manufacturers:
            parts.append(f"m{cid:04x}")
        else:
            p = ad.manufacturer_data[cid]
            parts.append(f"m{cid:04x}:{len(p)}:{p[:1].hex()}")
    parts += [f"u{u}" for u in sorted({short_uuid(x) for x in ad.service_uuids})]
    parts += [f"s{short_uuid(k)}:{len(v)}" for k, v in sorted(ad.service_data.items())]
    if ad.name:
        parts.append("n" + ad.name.strip().lower())
    if not parts:  # nothing to fingerprint on: fall back to the (ephemeral) address
        parts.append("a" + ad.address)
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:10]


class Kalman1D:
    """Tiny scalar Kalman filter for RSSI. Noise grows with elapsed time, so a
    stale estimate re-converges quickly instead of lagging."""

    def __init__(self, q_per_s: float = 2.0, r: float = 25.0) -> None:
        self.q, self.r = q_per_s, r
        self.x: float | None = None
        self.p = r
        self._t = 0.0

    def update(self, z: float, t: float) -> float:
        if self.x is None:
            self.x, self._t = float(z), t
            return self.x
        self.p += self.q * max(t - self._t, 0.02)
        self._t = t
        k = self.p / (self.p + self.r)
        self.x += k * (z - self.x)
        self.p *= 1 - k
        return self.x


def estimate_distance_ft(rssi: float, rssi_at_1m: float = -55.0, n: float = 2.2) -> float:
    """Log-distance path loss model. Approximate by nature — see README."""
    meters = 10 ** ((rssi_at_1m - rssi) / (10 * n))
    return meters * 3.28084


@dataclass(slots=True)
class Finding:
    detector: str  # "glasses" | "linger" | "follow"
    level: Level
    score: int
    title: str
    reasons: list[str] = field(default_factory=list)


@dataclass
class Track:
    """Everything we know about one fingerprint, in memory only."""

    fp: str
    first_seen: float
    last_seen: float
    name: str | None = None
    manufacturer_ids: tuple[int, ...] = ()
    service_uuids: tuple[str, ...] = ()
    kalman: Kalman1D = field(default_factory=Kalman1D)
    rssi_raw: int = -100
    count: int = 0
    history: deque = field(default_factory=lambda: deque(maxlen=96))  # (ts, smoothed rssi)
    addr_seen: dict[str, float] = field(default_factory=dict)
    epochs: dict[int, int] = field(default_factory=dict)  # location epoch -> bins present
    state: dict = field(default_factory=dict)  # per-detector scratch space
    findings: dict[str, Finding] = field(default_factory=dict)
    ignored: bool = False
    # latest raw material, for classification & the inspect view
    mfr_data: dict = field(default_factory=dict)       # company id -> payload
    service_data: dict = field(default_factory=dict)   # short uuid -> payload
    apple_types: tuple = ()
    cls: object = None                                 # classify.Classification | None
    sigkey: tuple = ()
    rssi_min: int = 0
    rssi_max: int = -200

    @property
    def rssi(self) -> float:
        return self.kalman.x if self.kalman.x is not None else float(self.rssi_raw)

    def concurrent_addresses(self, now: float, window: float = 60.0) -> int:
        return sum(1 for t in self.addr_seen.values() if now - t <= window)

    @property
    def top_finding(self) -> Finding | None:
        return max(self.findings.values(), key=lambda f: (f.level, f.score), default=None)


def trend_db(track: Track, now: float, window: float = 4.0) -> float | None:
    """Smoothed-RSSI change over ~`window` seconds (+ = getting closer)."""
    h = track.history
    if len(h) < 2 or h[-1][0] - h[0][0] < window / 2:
        return None
    ref = h[0]
    for item in h:
        if now - item[0] <= window:
            break
        ref = item
    if h[-1][0] - ref[0] < window / 2:
        return None
    return h[-1][1] - ref[1]


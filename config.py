"""Config: built-in defaults + optional JSON file. Nothing here ever writes
a file unless you run `python main.py --init-config`."""
from __future__ import annotations

import copy
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from catalog import DEFAULT_CATALOG
from classify import Rule
from models import Level, short_uuid

DEFAULT_CONFIG: dict = {
    "rssi_at_1m": -55,
    "path_loss_exponent": 2.2,
    "scan_mode": "active",
    "display_window_seconds": 60,
    "retain_minutes": 120,
    "max_tracks": 5000,
    # Vendors whose payload shape changes every advert; fingerprint by company ID only.
    "chatty_manufacturers": ["0x004C", "0x0006", "0x0075"],
    "alerts": {"bell": False, "bell_min_level": "likely"},
    "glasses": {
        "min_sightings": 2,
        "thresholds": {"possible": 30, "likely": 55, "strong": 75},
        "rssi_boost": {"rssi": -70, "points": 10},
        "manufacturers": [
            {"id": "0x01AB", "label": "Meta Platforms", "weight": 35},
            {"id": "0x058E", "label": "Meta Platforms Technologies", "weight": 35},
            {"id": "0x0D53", "label": "Luxottica (Ray-Ban/Oakley Meta)", "weight": 40},
            {"id": "0x03C2", "label": "Snap Inc. (Spectacles)", "weight": 40},
        ],
        "service_uuids": [
            {"uuid": "0xFD5F", "label": "Meta service UUID", "weight": 25},
        ],
        "name_patterns": [
            {"pattern": "ray-?ban|oakley|meta\\s*(ai|glasses)", "label": "eyewear name", "weight": 30},
            {"pattern": "spectacles", "label": "Snap Spectacles name", "weight": 30},
        ],
        # Matching any of these suppresses glasses findings (Quest headsets share Meta IDs).
        "exclude_name_patterns": ["quest", "oculus", "rift", "touch controller"],
        # A signal from these never counts unless a different kind of signal also matches.
        "never_alone_manufacturers": ["0x004C"],
    },
    # Location trackers (AirTag etc.): lower bar than unknown devices.
    "tracker": {"rssi": -65, "seconds": 60, "follow_min_environments": 2},
    # Extra catalog rules, checked before the built-in ones (see catalog.py for the format).
    "catalog": [],
    "lingering": {"enabled": True, "rssi_threshold": -50, "seconds": 120},
    "following": {
        "enabled": True,
        "bin_seconds": 30,
        "min_environments": 3,
        "min_span_seconds": 300,
        "env_overlap": 0.3,
        "min_env_devices": 2,
        "max_concurrent_addresses": 3,
    },
    # Your own devices. Fingerprint hashes (shown in the FP column) or "name:<substring>".
    "ignore": [],
    # Extra / overriding vendor names: {"0x1234": "Acme"}
    "vendors": {},
}

# Small built-in company-ID table (Bluetooth SIG assigned numbers).
BUILTIN_VENDORS: dict[int, str] = {
    0x0002: "Intel", 0x0006: "Microsoft", 0x000A: "Qualcomm/CSR", 0x000D: "Texas Instruments",
    0x000F: "Broadcom", 0x0059: "Nordic Semi", 0x0075: "Samsung", 0x0087: "Garmin",
    0x009E: "Bose", 0x00E0: "Google", 0x012D: "Sony", 0x0171: "Amazon",
    0x027D: "Huawei", 0x038F: "Xiaomi", 0x03C2: "Snap Inc.", 0x004C: "Apple",
    0x067C: "Tile", 0x01AB: "Meta Platforms", 0x058E: "Meta Platforms Tech.",
    0x0D53: "Luxottica", 0x00DC: "Procter & Gamble (Oral-B)", 0x0157: "Huami (Amazfit)",
}


def _int(v) -> int:
    return v if isinstance(v, int) else int(str(v), 0)


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v  # lists & scalars replace
    return out


@dataclass
class Sig:
    label: str
    weight: int


class Config:
    """Parsed, mutable config (the UI adjusts a few thresholds live)."""

    def __init__(self, raw: dict | None = None) -> None:
        self.raw = _merge(DEFAULT_CONFIG, raw or {})
        r = self.raw
        self.rssi_at_1m = float(r["rssi_at_1m"])
        self.path_loss_exponent = float(r["path_loss_exponent"])
        self.scan_mode = r["scan_mode"]
        self.display_window = float(r["display_window_seconds"])
        self.retain_s = float(r["retain_minutes"]) * 60
        self.max_tracks = int(r["max_tracks"])
        self.chatty = frozenset(_int(x) for x in r["chatty_manufacturers"])
        self.bell = bool(r["alerts"]["bell"])
        self.bell_min_level = Level.parse(r["alerts"]["bell_min_level"])

        g = r["glasses"]
        self.g_min_sightings = int(g["min_sightings"])
        self.g_thresholds = {k: int(v) for k, v in g["thresholds"].items()}
        self.g_boost_rssi = float(g["rssi_boost"]["rssi"])
        self.g_boost_points = int(g["rssi_boost"]["points"])
        self.g_mfr = {_int(m["id"]): Sig(m.get("label", hex(_int(m["id"]))), int(m.get("weight", 35)))
                      for m in g["manufacturers"]}
        self.g_uuid = {short_uuid(u["uuid"]): Sig(u.get("label", u["uuid"]), int(u.get("weight", 25)))
                       for u in g["service_uuids"]}
        self.g_names = [(re.compile(p["pattern"], re.I), Sig(p.get("label", p["pattern"]), int(p.get("weight", 30))))
                        for p in g["name_patterns"]]
        self.g_exclude = [re.compile(p, re.I) for p in g["exclude_name_patterns"]]
        self.g_never_alone = frozenset(_int(x) for x in g["never_alone_manufacturers"])

        l = r["lingering"]
        self.linger_enabled = bool(l["enabled"])
        self.linger_rssi = float(l["rssi_threshold"])
        self.linger_seconds = float(l["seconds"])

        t = r["tracker"]
        self.tracker_rssi = float(t["rssi"])
        self.tracker_seconds = float(t["seconds"])
        self.tracker_follow_env = int(t["follow_min_environments"])
        self.rules = [Rule.from_dict(d) for d in list(r["catalog"]) + DEFAULT_CATALOG]

        f = r["following"]
        self.follow_enabled = bool(f["enabled"])
        self.follow_bin = float(f["bin_seconds"])
        self.follow_min_env = int(f["min_environments"])
        self.follow_min_span = float(f["min_span_seconds"])
        self.follow_overlap = float(f["env_overlap"])
        self.follow_min_devices = int(f["min_env_devices"])
        self.follow_max_addr = int(f["max_concurrent_addresses"])

        self.ignore_fps: set[str] = set()
        self.ignore_names: list[str] = []
        for e in r["ignore"]:
            e = str(e).strip()
            if e.lower().startswith("name:"):
                self.ignore_names.append(e[5:].strip().lower())
            elif e:
                self.ignore_fps.add(e.lower())

        self.vendors = dict(BUILTIN_VENDORS)
        self.vendors.update({_int(k): v for k, v in r["vendors"].items()})

    def is_ignored(self, fp: str, name: str | None) -> bool:
        if fp in self.ignore_fps:
            return True
        return bool(name) and any(n in name.lower() for n in self.ignore_names)

    def vendor_name(self, cid: int) -> str | None:
        return self.vendors.get(cid)


def user_config_path() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "anti-gtfo" / "config.json"


def find_config(explicit: str | None) -> Path | None:
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            raise SystemExit(f"config file not found: {p}")
        return p
    for p in (Path("anti-gtfo.json"), user_config_path()):
        if p.is_file():
            return p
    return None


def load_config(path: Path | None) -> Config:
    if path is None:
        return Config()
    try:
        return Config(json.loads(path.read_text(encoding="utf-8")))
    except (json.JSONDecodeError, KeyError, ValueError, TypeError, re.error) as e:
        raise SystemExit(f"invalid config {path}: {e}")


def write_default_config(path: Path) -> None:
    if path.exists():
        raise SystemExit(f"{path} already exists; not overwriting")
    path.write_text(json.dumps(DEFAULT_CONFIG, indent=2) + "\n", encoding="utf-8")

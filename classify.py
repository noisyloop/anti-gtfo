"""Match a Track against catalog rules to label what the device claims to be."""
from __future__ import annotations

import re
from dataclasses import dataclass

from models import Track


def _list(v) -> list:
    return [] if v is None else list(v) if isinstance(v, (list, tuple)) else [v]


def _int(v) -> int:
    return v if isinstance(v, int) else int(str(v), 0)


@dataclass(frozen=True)
class Classification:
    label: str
    kind: str
    risk: str
    note: str = ""


@dataclass(frozen=True)
class Rule:
    cls: Classification
    mfr: tuple = ()
    apple: tuple = ()
    uuid: tuple = ()
    sdata_uuid: tuple = ()
    sdata_prefix: tuple = ()
    name: re.Pattern | None = None

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        from models import short_uuid
        r = cls(Classification(d["label"], d.get("kind", "other"), d.get("risk", "none"), d.get("note", "")),
                tuple(_int(x) for x in _list(d.get("manufacturer_id"))),
                tuple(_int(x) for x in _list(d.get("apple_type"))),
                tuple(short_uuid(x) for x in _list(d.get("service_uuid"))),
                tuple(short_uuid(x) for x in _list(d.get("service_data_uuid"))),
                tuple(str(x).lower() for x in _list(d.get("service_data_prefix"))),
                re.compile(d["name_pattern"], re.I) if d.get("name_pattern") else None)
        if not (r.mfr or r.apple or r.uuid or r.sdata_uuid or r.name):
            raise ValueError(f"catalog rule '{d['label']}' has no match fields")
        return r

    def matches(self, t: Track) -> bool:
        if self.mfr and not any(c in t.manufacturer_ids for c in self.mfr):
            return False
        if self.apple and not any(a in t.apple_types for a in self.apple):
            return False
        if self.uuid and not any(u in t.service_uuids for u in self.uuid):
            return False
        if self.sdata_uuid:
            hits = [t.service_data[u] for u in self.sdata_uuid if u in t.service_data]
            if not hits:
                return False
            if self.sdata_prefix and not any(h.hex().startswith(p) for h in hits for p in self.sdata_prefix):
                return False
        if self.name and not (t.name and self.name.search(t.name)):
            return False
        return True


def classify(t: Track, rules: list[Rule]) -> Classification | None:
    for r in rules:
        if r.matches(t):
            return r.cls
    return None

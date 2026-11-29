"""Synthetic source for `--demo` and testing without Bluetooth hardware."""
from __future__ import annotations

import asyncio
import random
import time
from typing import Callable

from models import Advert
from scanner.base import Source


class DemoSource(Source):
    name = "demo"

    def __init__(self) -> None:
        self.status = "DEMO (simulated devices)"

    async def run(self, emit: Callable[[Advert], None]) -> None:
        rnd = random.Random(7)
        t0 = time.time()

        def dev(addr, rssi, name=None, mfr=None, uuids=(), sdata=None):
            return {"addr": addr, "base": rssi, "name": name, "mfr": mfr or {}, "uuids": uuids,
                    "sdata": sdata or {}}

        findmy = bytes([0x12, 0x19, 0x00]) + bytes(range(22)) + b"\x00\x00"
        follower = dev("FO:LL:OW:ER:00:01", -62, None, {0x004C: findmy})  # AirTag-style
        extras = [
            dev("TO:OT:HB:00:00:01", -66, "Oral-B Toothbrush", {0x00DC: b"\x03V\x04\x030\x00\x02"}),
            dev("TV:00:00:00:00:01", -72, "[TV] Samsung 7 Series (55)", {0x0075: b"\x42\x04"}),
            dev("TI:LE:00:00:00:01", -80, None, {}, ("0000feed-0000-1000-8000-00805f9b34fb",)),
            dev("WA:TC:H0:00:00:01", -58, "Galaxy Watch5 (A1B2)", {0x0075: b"\x01"}),
            dev("PO:DS:00:00:00:01", -64, None, {0x004C: bytes([0x07, 0x19]) + bytes(25)}),
            dev("FP:00:00:00:00:01", -70, None, {}, ("0000fe2c-0000-1000-8000-00805f9b34fb",)),
        ]
        lingerer = dev("LI:NG:ER:00:00:01", -46, "Tag-9F", {0xBEEF: b"\x01\x02"})
        glasses = dev("GL:AS:SE:S0:00:01", -85, "Ray-Ban Meta 7C1A",
                      {0x01AB: b"\x01\x00\x10", 0x0D53: b"\x02"}, ("0000fd5f-0000-1000-8000-00805f9b34fb",))
        quest = dev("QU:ES:T0:00:00:01", -60, "Meta Quest 3", {0x01AB: b"\x01\x00\x10"})
        own = dev("MY:00:00:00:00:01", -45, "My Watch", {0x0087: b"\x01"})

        def crowd(loc: int):
            r = random.Random(loc)
            out = []
            for i in range(25):
                cid = r.choice([0x004C, 0x004C, 0x0075, 0x00E0, 0x0006])
                out.append(dev(f"{loc:02X}:CR:{i:02X}:00:00:00", r.randint(-95, -60), f"dev-{loc}-{i}",
                               {cid: bytes([r.randint(0, 255)] * 3)}))
            return out

        while True:
            el = time.time() - t0
            loc = int(el // 25)  # "surroundings" change every 25 s
            devs = crowd(loc) + [follower]
            if loc % 2 == 0:  # "home": the rest of the room only exists at the first/third place
                devs += [lingerer, quest, own, *extras]
            if el > 8:  # glasses walk closer over time
                glasses["base"] = min(-48, -85 + (el - 8) * 1.0)
                devs.append(glasses)
            for d in devs:
                if rnd.random() < 0.5:
                    emit(Advert(time.time(), d["addr"], int(d["base"] + rnd.gauss(0, 4)), d["name"],
                                d["mfr"], d["uuids"], d["sdata"]))
            await asyncio.sleep(0.2)

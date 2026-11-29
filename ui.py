"""Rich live terminal UI: device table, alert feed, hot/cold locator, key input."""
from __future__ import annotations

import asyncio
import os
import sys
import threading
import time

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from catalog import APPLE_TYPES, STANDARD_UUIDS
from config import Config
from engine import Engine
from models import APPLE, Level, Track, apple_records, estimate_distance_ft, trend_db
from scanner.base import Source

LEVEL_STYLE = {Level.POSSIBLE: "yellow", Level.LIKELY: "dark_orange", Level.STRONG: "bold red"}
TAGS = {"glasses": "GLASSES", "linger": "LINGER", "follow": "FOLLOW"}
SPARK = "▁▂▃▄▅▆▇█"
RISK_STYLE = {"tracker": "magenta", "privacy": "cyan"}

_DIGITS = {
    "0": ["███", "█ █", "█ █", "█ █", "███"], "1": [" █ ", "██ ", " █ ", " █ ", "███"],
    "2": ["███", "  █", "███", "█  ", "███"], "3": ["███", "  █", "███", "  █", "███"],
    "4": ["█ █", "█ █", "███", "  █", "  █"], "5": ["███", "█  ", "███", "  █", "███"],
    "6": ["███", "█  ", "███", "█ █", "███"], "7": ["███", "  █", "  █", "  █", "  █"],
    "8": ["███", "█ █", "███", "█ █", "███"], "9": ["███", "█ █", "███", "  █", "███"],
    ">": ["█  ", " █ ", "  █", " █ ", "█  "], "~": ["   ", " ██", "█ █", "██ ", "   "],
}


def big_number(s: str) -> list[str]:
    return ["  ".join(_DIGITS.get(c, _DIGITS["~"])[r] for c in s) for r in range(5)]


# --------------------------------------------------------------------------- keys
def parse_keys(data: bytes) -> list[str]:
    keys, i = [], 0
    while i < len(data):
        b = data[i]
        if b == 0x1B:
            if data[i + 1:i + 2] in (b"[", b"O") and i + 2 < len(data):
                final = data[i + 2]
                keys.append({0x41: "up", 0x42: "down"}.get(final, "?"))
                i += 3
                continue
            keys.append("esc")
        elif b in (10, 13):
            keys.append("enter")
        elif b == 3:
            keys.append("quit")
        else:
            keys.append(chr(b))
        i += 1
    return keys


class KeyReader:
    """Reads single keypresses on a thread; pushes them into an asyncio queue."""

    def __init__(self, loop: asyncio.AbstractEventLoop, q: asyncio.Queue) -> None:
        self.loop, self.q = loop, q
        self._stop = threading.Event()
        self._old = None
        self.enabled = sys.stdin.isatty()

    def _put(self, k: str) -> None:
        self.loop.call_soon_threadsafe(self.q.put_nowait, k)

    def start(self) -> None:
        if not self.enabled:
            return
        target = self._win if sys.platform == "win32" else self._posix
        if sys.platform != "win32":
            import termios, tty
            self._fd = sys.stdin.fileno()
            self._old = termios.tcgetattr(self._fd)
            tty.setcbreak(self._fd)
        threading.Thread(target=target, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        if self._old is not None:
            import termios
            termios.tcsetattr(self._fd, termios.TCSADRAIN, self._old)

    def _posix(self) -> None:
        import select
        while not self._stop.is_set():
            r, _, _ = select.select([self._fd], [], [], 0.1)
            if r:
                try:
                    data = os.read(self._fd, 32)
                except OSError:
                    return
                for k in parse_keys(data):
                    self._put(k)

    def _win(self) -> None:  # pragma: no cover
        import msvcrt
        while not self._stop.is_set():
            if not msvcrt.kbhit():
                time.sleep(0.03)
                continue
            ch = msvcrt.getwch()
            if ch in ("\x00", "\xe0"):
                self._put({"H": "up", "P": "down"}.get(msvcrt.getwch(), "?"))
            elif ch == "\x03":
                self._put("quit")
            elif ch == "\x1b":
                self._put("esc")
            elif ch == "\r":
                self._put("enter")
            else:
                self._put(ch)


# --------------------------------------------------------------------------- UI
def _vendor(cfg: Config, t: Track) -> str:
    if not t.manufacturer_ids:
        return "—"
    parts = []
    for cid in t.manufacturer_ids[:2]:
        parts.append(f"0x{cid:04X} {cfg.vendor_name(cid) or '?'}")
    return ", ".join(parts)


def _uuids(t: Track) -> str:
    if not t.service_uuids:
        return "—"
    u = [x.upper() if len(x) == 4 else x[:8] for x in t.service_uuids[:3]]
    return ",".join(u) + (f" +{len(t.service_uuids) - 3}" if len(t.service_uuids) > 3 else "")


class UI:
    def __init__(self, engine: Engine, sources: list[Source], console: Console | None = None) -> None:
        self.engine, self.sources, self.cfg = engine, sources, engine.cfg
        self.console = console or Console()
        self.selected: str | None = None
        self.mode = "list"
        self.filter = "all"
        self.msg = ""
        self.msg_until = 0.0
        self.started = time.time()
        engine.alerts.on_alert = lambda a: self.console.bell()

    # -- helpers ------------------------------------------------------------
    def ft(self, t: Track) -> float:
        return estimate_distance_ft(t.rssi, self.cfg.rssi_at_1m, self.cfg.path_loss_exponent)

    def rows(self, now: float) -> list[Track]:
        def key(t: Track):
            top = t.top_finding
            return (-(top.level if top and not t.ignored else 0), t.ignored, -t.rssi)
        act = self.engine.active(now)
        if self.filter == "flagged":
            act = [t for t in act if not t.ignored and (t.findings or (t.cls and t.cls.risk != "none"))]
        elif self.filter == "unclassified":
            act = [t for t in act if t.cls is None]
        elif self.filter != "all":
            act = [t for t in act if t.cls and t.cls.kind == self.filter]
        return sorted(act, key=key)

    def filter_options(self, now: float) -> list[str]:
        act = self.engine.active(now)
        kinds = sorted({t.cls.kind for t in act if t.cls})
        return ["all", "flagged", *kinds] + (["unclassified"] if any(t.cls is None for t in act) else [])

    def flash(self, text: str, now: float) -> None:
        self.msg, self.msg_until = text, now + 4

    # -- key handling -----------------------------------------------------------
    def handle_key(self, k: str, now: float) -> bool:
        """Returns True to quit."""
        c = self.cfg
        rows = self.rows(now)
        fps = [t.fp for t in rows]
        idx = fps.index(self.selected) if self.selected in fps else 0
        if k in ("q", "quit"):
            return True
        if k in ("up", "k") and fps:
            self.selected = fps[max(idx - 1, 0)]
        elif k in ("down", "j") and fps:
            self.selected = fps[min(idx + 1, len(fps) - 1)]
        elif k in ("enter", "l"):
            if self.mode == "locator":
                self.mode = "list"
            elif fps:
                self.selected = fps[idx]
                self.mode = "locator"
        elif k == "esc":
            self.mode = "list"
        elif k == "e" and (self.mode == "inspect" or fps):
            if self.mode != "inspect" and fps:
                self.selected = fps[idx]
            self.mode = "list" if self.mode == "inspect" else "inspect"
        elif k == "f":
            opts = self.filter_options(now)
            self.filter = opts[(opts.index(self.filter) + 1) % len(opts)] if self.filter in opts else "all"
            self.selected = None
        elif k == "n":
            self.engine.mark_new_location(now)
            self.flash("marked new location", now)
        elif k == "i" and fps:
            t = rows[idx]
            self.engine.ignore(t.fp)
            self.flash(f"ignored {t.fp} this session — add it to config \"ignore\" to keep", now)
        elif k == "b":
            c.bell = not c.bell
            self.flash(f"bell {'on' if c.bell else 'off'}", now)
        elif k == "[":
            c.linger_rssi -= 2
        elif k == "]":
            c.linger_rssi += 2
        elif k == "-":
            c.linger_seconds = max(10, c.linger_seconds - 30)
        elif k in ("=", "+"):
            c.linger_seconds += 30
        if self.selected is None and fps:
            self.selected = fps[0]
        return False

    # -- rendering ----------------------------------------------------------------
    def render(self, now: float):
        if self.selected not in self.engine.tracks:
            rows = self.rows(now)
            self.selected = rows[0].fp if rows else None
        parts = [self._header(now)]
        if self.mode == "locator" and self.selected in self.engine.tracks:
            parts.append(self._locator(self.engine.tracks[self.selected], now))
        elif self.mode == "inspect" and self.selected in self.engine.tracks:
            parts.append(self._inspect(self.engine.tracks[self.selected], now))
        else:
            parts += [self._alerts(), self._table(now)]
        parts.append(self._footer(now))
        return Group(*parts)

    def _header(self, now: float) -> Panel:
        e, c = self.engine, self.cfg
        n_act = len(e.active(now))
        alerts = sum(1 for t in e.active(now) if t.findings and not t.ignored)
        line = Text()
        line.append(" anti-gtfo ", "bold black on cyan")
        for s in self.sources:
            line.append(f"  {s.name}: {s.status}", "red" if s.error else "green")
        line.append(f"   devices {n_act} active / {len(e.tracks)} seen   adverts {e.total_adverts}")
        line.append(f"   alerts {alerts}", "bold red" if alerts else "dim")
        line.append(f"\n linger: unknown vendor ≥ {c.linger_rssi:.0f} dBm "
                    f"(~{estimate_distance_ft(c.linger_rssi, c.rssi_at_1m, c.path_loss_exponent):.0f} ft) "
                    f"for {c.linger_seconds / 60:.1f} min   epoch {e.env.epoch}   filter {self.filter}   bell {'on' if c.bell else 'off'}", "dim")
        for s in self.sources:
            if s.error:
                line.append(f"\n ⚠ {s.name}: {s.error}", "bold red")
                line.append("  (see README per-OS notes)", "red")
        return Panel(line, padding=(0, 1))

    def _alerts(self) -> Panel:
        t = Text()
        recent = list(self.engine.alerts.history)[-4:]
        if not recent:
            t.append("no alerts", "dim")
        for a in reversed(recent):
            t.append(time.strftime("%H:%M:%S ", time.localtime(a.ts)), "dim")
            t.append(f"[{a.level.label.upper()}] ", LEVEL_STYLE.get(a.level, ""))
            t.append(f"{a.name}: {a.title} — {a.detail}\n")
        t.rstrip()
        return Panel(t, title="alerts", title_align="left", padding=(0, 1))

    def _table(self, now: float) -> Table:
        rows = self.rows(now)
        h = max(5, self.console.height - 17)
        idx = next((i for i, t in enumerate(rows) if t.fp == self.selected), 0)
        start = min(max(idx - h // 2, 0), max(len(rows) - h, 0))
        tb = Table(box=None, pad_edge=False, header_style="bold", expand=True)
        for col, kw in [("", {"width": 1}), ("Name", {"max_width": 16}), ("Vendor", {"max_width": 20}),
                        ("Type", {"max_width": 26}), ("Services", {"max_width": 10}), ("dBm", {"justify": "right", "width": 4}),
                        ("ft", {"justify": "right", "width": 4}), ("First", {"width": 8}),
                        ("Seen", {"justify": "right", "width": 5}), ("Conf", {"width": 8}),
                        ("Flags", {"max_width": 18}), ("FP", {"width": 10})]:
            tb.add_column(col, no_wrap=True, overflow="ellipsis", **kw)
        for t in rows[start:start + h]:
            top = t.top_finding if not t.ignored else None
            risk = t.cls.risk if t.cls else "none"
            style = (LEVEL_STYLE.get(top.level, "") if top else
                     "dim" if t.ignored else RISK_STYLE.get(risk, ""))
            g = t.findings.get("glasses")
            tags = " ".join([*(TAGS[k] for k in t.findings), *([risk.upper()] if risk != "none" else [])]) \
                if not t.ignored else "ignored"
            ft = self.ft(t)
            row = ["▶" if t.fp == self.selected else "", t.name or "—", _vendor(self.cfg, t),
                   t.cls.label if t.cls else "—", _uuids(t), f"{t.rssi:.0f}", f"{max(ft, 1):.0f}" if ft < 100 else ">99",
                   time.strftime("%H:%M:%S", time.localtime(t.first_seen)),
                   f"{max(now - t.last_seen, 0):.0f}s", g.level.label if g and not t.ignored else "",
                   tags, t.fp]
            tb.add_row(*row, style=style + (" reverse" if t.fp == self.selected else ""))
        if not rows:
            tb.add_row("", "waiting for devices…")
        return tb

    def _locator(self, t: Track, now: float) -> Panel:
        age = now - t.last_seen
        ft = self.ft(t)
        digits = ">99" if ft > 99 else str(max(1, round(ft)))
        frac = min(max((t.rssi + 100) / 60, 0), 1)  # -100 dBm .. -40 dBm
        width = max(20, self.console.width - 10)
        filled = int(frac * width)
        color = "blue" if frac < .25 else "cyan" if frac < .5 else "yellow" if frac < .75 else "red"
        meter = Text("█" * filled, color)
        meter.append("░" * (width - filled), "grey30")

        d = trend_db(t, now)
        if age > 5:
            trend = Text(f"SIGNAL LOST ({age:.0f}s)", "bold grey50")
        elif d is None:
            trend = Text("… gathering", "dim")
        elif d >= 2:
            trend = Text("▲ WARMER", "bold red")
        elif d <= -2:
            trend = Text("▼ COLDER", "bold blue")
        else:
            trend = Text("■ STEADY", "bold white")

        pts = [v for ts, v in t.history if now - ts < 40]
        spark = "".join(SPARK[min(7, max(0, int((v + 100) / 60 * 8)))] for v in pts[-width:])
        body = Group(
            Text(f"{t.name or '—'}   {_vendor(self.cfg, t)}   [{t.fp}]", "bold"),
            Text(""),
            Text("\n".join(big_number(digits)) + "   FT", "bold", justify="center"),
            Text(""),
            Text(f"{t.rssi:.0f} dBm (raw {t.rssi_raw})   ", justify="center").append_text(trend),
            meter,
            Text(spark, "dim"),
        )
        return Panel(body, title="locator — walk toward the device; closer = warmer", title_align="left")

    def _inspect(self, t: Track, now: float) -> Panel:
        c = self.cfg
        g = Table.grid(padding=(0, 2))
        g.add_column(style="bold cyan", no_wrap=True)
        g.add_column(overflow="fold")
        cls = t.cls
        g.add_row("Name", t.name or "— (not broadcast)")
        g.add_row("Fingerprint", t.fp + ("   (add to config \"ignore\" to hide your own)" if not t.ignored else "   [ignored]"))
        g.add_row("Looks like", f"{cls.label}   [{cls.kind}, risk: {cls.risk}]" if cls else "unclassified")
        if cls and cls.note:
            g.add_row("Note", Text(cls.note, RISK_STYLE.get(cls.risk, "")))
        g.add_row("Vendors", ", ".join(f"0x{i:04X} {c.vendor_name(i) or 'unknown'}" for i in t.manufacturer_ids) or "none broadcast")
        for f in t.findings.values():
            g.add_row("Finding", Text(f"[{f.level.label.upper()}] {f.title}: {'; '.join(f.reasons)}",
                                      LEVEL_STYLE.get(f.level, "")))
        dur = max(t.last_seen - t.first_seen, 1)
        g.add_row("Signal", f"{t.rssi:.0f} dBm smoothed (raw {t.rssi_raw}, range {t.rssi_min}..{t.rssi_max}) "
                            f"≈ {self.ft(t):.0f} ft")
        g.add_row("Activity", f"{t.count} adverts, ~{t.count / dur:.1f}/s; first "
                              f"{time.strftime('%H:%M:%S', time.localtime(t.first_seen))}, last {now - t.last_seen:.0f}s ago; "
                              f"{t.concurrent_addresses(now)} address(es) now; "
                              f"{sum(1 for h in t.epochs.values() if h >= 2)} location epoch(s)")
        for u in t.service_uuids:
            g.add_row("Service", f"{u.upper() if len(u) == 4 else u}  {STANDARD_UUIDS.get(u.upper(), '')}")
        for cid, p in t.mfr_data.items():
            g.add_row(f"Mfr 0x{cid:04X}", p.hex(" "))
            if cid == APPLE:
                names = [f"0x{k:02X} {APPLE_TYPES.get(k, '?')}" for k in apple_records(p)]
                g.add_row("  Apple types", ", ".join(names))
        for u, p in t.service_data.items():
            g.add_row(f"Svc data {u.upper()}", p.hex(" "))
        if cls and cls.risk == "privacy":
            g.add_row("Limits", "Bluetooth adverts cannot show what the app does with your location or data.")
        return Panel(g, title="inspect", title_align="left")

    def _footer(self, now: float) -> Text:
        if now < self.msg_until:
            return Text(" " + self.msg, "bold cyan")
        keys = ("↑↓ select  enter locator  e inspect  f filter  n new-location  i ignore  b bell  "
                "[ ] close-dBm  - = linger-time  q quit")
        if self.mode in ("locator", "inspect"):
            keys = "esc back  ↑↓ other device  e inspect  enter locator  q quit"
        return Text(" " + keys, "dim")

    # -- main loop ---------------------------------------------------------------
    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue()
        keys = KeyReader(loop, q)
        keys.start()
        try:
            with Live(self.render(time.time()), console=self.console, screen=True,
                      auto_refresh=False) as live:
                while True:
                    now = time.time()
                    while not q.empty():
                        if self.handle_key(q.get_nowait(), now):
                            return
                    live.update(self.render(now), refresh=True)
                    await asyncio.sleep(0.15)
        finally:
            keys.stop()

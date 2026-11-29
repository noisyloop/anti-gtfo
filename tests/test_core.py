import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import Config
from engine import Engine
from models import Advert, Level, fingerprint, short_uuid, trend_db

FD5F = "0000fd5f-0000-1000-8000-00805f9b34fb"


def feed(e, addr="AA", rssi=-60, name=None, mfr=None, uuids=(), n=3, t0=1000.0, dt=1.0):
    for i in range(n):
        e.ingest(Advert(t0 + i * dt, addr, rssi, name, mfr or {}, tuple(uuids)))
        e.tick(t0 + i * dt)
    e.tick(t0 + n * dt)
    return next(iter(e.tracks.values()))


def level(t):
    f = t.findings.get("glasses")
    return f.level if f else Level.NONE


def test_short_uuid():
    assert short_uuid(FD5F) == "fd5f" and short_uuid("0xFD5F") == "fd5f"


def test_fingerprint_ignores_mac():
    a = Advert(0, "AA", -50, "X", {0x1234: b"\x01\x02"})
    b = Advert(0, "BB", -80, "X", {0x1234: b"\x01\xff"})
    assert fingerprint(a) == fingerprint(b)
    assert fingerprint(a) != fingerprint(Advert(0, "AA", -50, "Y", {0x1234: b"\x01\x02"}))


def test_meta_mfr_alone_is_only_possible():
    t = feed(Engine(Config()), mfr={0x01AB: b"\x01\x00"}, rssi=-40)
    assert level(t) == Level.POSSIBLE


def test_mfr_plus_uuid_plus_name_is_strong():
    t = feed(Engine(Config()), name="Ray-Ban Meta 1A", mfr={0x01AB: b"\x01"}, uuids=[FD5F], rssi=-55)
    assert level(t) == Level.STRONG


def test_quest_excluded():
    t = feed(Engine(Config()), name="Meta Quest 3", mfr={0x01AB: b"\x01"}, uuids=[FD5F])
    assert level(t) == Level.NONE


def test_apple_alone_never_flagged():
    t = feed(Engine(Config()), mfr={0x004C: b"\x10\x05"})
    assert level(t) == Level.NONE
    cfg = Config({"glasses": {"manufacturers": [{"id": "0x004C", "weight": 60}]}})
    assert level(feed(Engine(cfg), mfr={0x004C: b"\x10\x05"})) == Level.NONE


def test_unknown_close_lingering():
    e = Engine(Config({"lingering": {"seconds": 60}}))
    feed(e, mfr={0xBEEF: b"\x01"}, rssi=-40, n=100, dt=1.0)
    t = next(iter(e.tracks.values()))
    assert "linger" in t.findings
    k = Engine(Config({"lingering": {"seconds": 60}}))  # known vendor: no alert
    feed(k, mfr={0x0087: b"\x01"}, rssi=-40, n=100)
    assert "linger" not in next(iter(k.tracks.values())).findings


def test_ignore_by_name():
    e = Engine(Config({"ignore": ["name:my watch"]}))
    t = feed(e, name="My Watch", mfr={0xBEEF: b"\x01"}, rssi=-30, n=200)
    assert t.ignored and not t.findings.get("linger")
    assert not e.alerts.history


def test_following_across_epochs():
    cfg = Config({"following": {"bin_seconds": 10, "min_span_seconds": 60, "min_environments": 3}})
    e = Engine(cfg)
    now = 0.0
    for loc in range(4):
        for _ in range(4):  # 4 bins per location
            for i in range(6):
                e.ingest(Advert(now, f"L{loc}-{i}", -70, f"dev{loc}-{i}"))
            e.ingest(Advert(now, "FOLLOWER", -60, None, {0xBEEF: b"\x01"}))
            now += 10
            e.tick(now)
    f = next(t for t in e.tracks.values() if t.manufacturer_ids == (0xBEEF,))
    assert "follow" in f.findings, f.epochs
    assert not any("follow" in t.findings for t in e.tracks.values() if t is not f)


def test_trend():
    e = Engine(Config())
    for i in range(20):
        e.ingest(Advert(i * 0.5, "A", -80 + i, None, {0xBEEF: b"\x01"}))
    t = next(iter(e.tracks.values()))
    assert trend_db(t, 9.5) > 2


def test_service_uuid_signal_counts():
    t = feed(Engine(Config()), mfr={0x01AB: b"\x01"}, uuids=[FD5F], rssi=-90)
    assert t.service_uuids == ("fd5f",)
    assert level(t) == Level.LIKELY  # mfr 35 + uuid 25

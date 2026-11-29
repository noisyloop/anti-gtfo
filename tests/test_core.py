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


FINDMY = bytes([0x12, 0x19]) + bytes(25)


def only(e):
    return next(iter(e.tracks.values()))


def test_airtag_classified_and_separate_fingerprint():
    e = Engine(Config())
    feed(e, addr="T", mfr={0x004C: FINDMY})
    e.ingest(Advert(2000.0, "P", -60, None, {0x004C: bytes([0x10, 0x05, 1, 2, 3, 4, 5])}))
    kinds = {t.cls.kind if t.cls else None for t in e.tracks.values()}
    assert len(e.tracks) == 2 and kinds == {"tracker", "phone"}


def test_apple_alternating_types_stay_one_fingerprint():
    a = fingerprint(Advert(0, "A", -50, None, {0x004C: bytes([0x10, 0x01, 9])}), frozenset({0x004C}))
    b = fingerprint(Advert(0, "A", -50, None, {0x004C: bytes([0x0C, 0x01, 9])}), frozenset({0x004C}))
    assert a == b


def test_merge_apple_union():
    from models import apple_records, merge_apple
    m = merge_apple(bytes([0x10, 0x01, 9]), bytes([0x07, 0x02, 1, 2]))
    assert sorted(apple_records(m)) == [0x07, 0x10]


def test_oral_b_privacy_not_unknown_linger():
    e = Engine(Config({"lingering": {"seconds": 30}}))
    t = feed(e, name="Oral-B Toothbrush", mfr={0x00DC: b"\x03V"}, rssi=-40, n=100)
    assert t.cls.kind == "personal-care" and t.cls.risk == "privacy"
    assert "linger" not in t.findings


def test_name_classes():
    for name, kind in [("[TV] Samsung 7 Series (55)", "tv"), ("Galaxy Watch5 (AB)", "wearable"),
                       ("Meta Quest 3", "vr"), ("MacBook Pro", "computer")]:
        assert feed(Engine(Config()), name=name, mfr={0x0075: b"\x01"}).cls.kind == kind, name


def test_tile_service_uuid():
    t = feed(Engine(Config()), uuids=["0000feed-0000-1000-8000-00805f9b34fb"])
    assert t.cls.kind == "tracker"


def test_google_fmdn_service_data():
    e = Engine(Config())
    for i in range(3):
        e.ingest(Advert(1000.0 + i, "G", -60, None, {}, (), {"0000feaa-0000-1000-8000-00805f9b34fb": b"\x41" + bytes(20)}))
    assert only(e).cls.kind == "tracker"


def test_tracker_lingers_sooner_and_follows_with_two_epochs():
    cfg = Config({"tracker": {"seconds": 30}, "following": {"bin_seconds": 10, "min_span_seconds": 60}})
    e = Engine(cfg)
    now = 0.0
    for loc in range(2):
        for _ in range(4):
            for i in range(6):
                e.ingest(Advert(now, f"L{loc}-{i}", -80, f"dev{loc}-{i}"))
            e.ingest(Advert(now, f"TAG{loc}", -60, None, {0x004C: FINDMY}))
            now += 10
            e.tick(now)
    tag = next(t for t in e.tracks.values() if t.cls and t.cls.kind == "tracker")
    assert "follow" in tag.findings and "linger" in tag.findings


def test_custom_catalog_rule_first():
    cfg = Config({"catalog": [{"label": "My Gadget", "kind": "other", "manufacturer_id": "0x0075"}]})
    assert feed(Engine(cfg), mfr={0x0075: b"\x01"}).cls.label == "My Gadget"


def test_following_when_a_bin_straddles_the_move():
    cfg = Config({"following": {"bin_seconds": 10, "min_span_seconds": 60}, "tracker": {"follow_min_environments": 2}})
    e = Engine(cfg)
    now = 0.0

    def bin_(names):
        nonlocal now
        for n in names:
            e.ingest(Advert(now, n, -70, n))
        e.ingest(Advert(now, "F", -60, None, {0xBEEF: b"\x01"}))
        now += 10
        e.tick(now)

    old = [f"old{i}" for i in range(8)]
    new = [f"new{i}" for i in range(8)]
    for _ in range(3):
        bin_(old)
    bin_(old + new)  # straddling bin
    for _ in range(3):
        bin_(new)
    assert e.env.epoch == 1
    f = next(t for t in e.tracks.values() if t.manufacturer_ids == (0xBEEF,))
    assert sum(1 for h in f.epochs.values() if h >= 2) == 2


def test_wifi_parsers():
    from scanner.wifi import parse_airport, parse_netsh, parse_nmcli
    assert parse_nmcli("AA\\:BB\\:CC\\:DD\\:EE\\:FF:My\\:Net:80\n") == [("AA:BB:CC:DD:EE:FF", "My:Net", -60)]
    netsh = ("SSID 1 : Home\n    Authentication : WPA2\n    BSSID 1                 : aa:bb:cc:dd:ee:ff\n"
             "         Signal             : 70%\n")
    assert parse_netsh(netsh) == [("aa:bb:cc:dd:ee:ff", "Home", -65)]
    ap = "                            SSID BSSID             RSSI CHANNEL\n                          Cafe aa:bb:cc:dd:ee:01 -61  6       Y  US WPA2\n"
    assert parse_airport(ap) == [("aa:bb:cc:dd:ee:01", "Cafe", -61)]


def test_wifi_ap_flows_through_engine():
    e = Engine(Config())
    e.ingest(Advert(1.0, "wifi:aa:bb:cc:dd:ee:ff", -40, "FreeCam-1234", {}, ("wifi-aabbcc",)))
    t = only(e)
    assert t.name == "FreeCam-1234" and t.service_uuids == ("wifi-aabbcc",)

# anti-gtfo

A small, local **counter-surveillance scanner** for personal safety. It listens to Bluetooth Low Energy
(BLE) advertisements, and optionally nearby Wi-Fi access points, and highlights:

- devices that look like **smart glasses**,
- **trackers** (AirTag / Find My, Tile, Google, Samsung) that stay close or keep turning up as you move,
- **unknown devices** that sit very close to you for a long time,
- anything **following you** across different places.

It also labels every device it sees (TV, watch, toothbrush, ...) and has an inspect view for checking
your own gear.

- No API, no account, no network. It talks to your OS Bluetooth stack (via [`bleak`](https://github.com/hbldh/bleak))
  and, with `--wifi`, your OS Wi-Fi scan tool.
- Never connects to, pairs with, or writes to any device.
- No database. Scan data lives in memory and is wiped on exit. The only file it will ever write is an
  optional config, and only if you run `--init-config`.

### What it is for, and what it is not

The **behavior** detections (following, lingering, tracker close by, glasses signals) are the protective
part. The **device labels** are for identification and inspection only: more labels do not make you safer.
It cannot see what a device or its app does with your data. A toothbrush that sends your location to a
server does so over your phone's internet connection, which a Bluetooth scanner never sees. For that,
audit app permissions and watch network traffic (router/DNS logs).

### Status

Unit-tested (`pytest tests`) and exercised with `--demo`. It has **not** been run against real Bluetooth or
Wi-Fi hardware yet, so expect rough edges on first use per OS. Some catalog signatures are unverified.

## Install

Python 3.10+.

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Try it without Bluetooth hardware: `python main.py --demo` (simulated devices and alerts).
Add nearby Wi-Fi access points: `python main.py --wifi` (see the Wi-Fi section).

### Per-OS notes

**Linux** — needs BlueZ (`bluetoothd` running) and a BLE adapter. Scanning over D-Bus usually works as
a normal user on a desktop session. If you get permission errors, run with `sudo -E .venv/bin/python main.py`.
Multiple adapters: `--adapter hci1`.

**macOS** — the first run triggers a Bluetooth permission prompt for your terminal app. If you dismissed it:
System Settings → Privacy & Security → Bluetooth → enable your terminal. macOS hides real MAC addresses
(this is why devices are fingerprinted by payload, not MAC).

**Windows 10+** — turn Bluetooth on and use a BLE-capable (4.0+) adapter. No admin needed. Use a normal
terminal (Windows Terminal recommended) for the live UI.

## Usage

```
python main.py [--config FILE] [--close-rssi -50] [--linger-seconds 120] [--bell]
               [--wifi | --wifi-only] [--passive] [--adapter hci0] [--demo] [--init-config]
```

| Key | Action |
|---|---|
| ↑ ↓ / j k | select device |
| Enter / l | **locator mode** for the selected device (Esc/Enter to leave) |
| e | **inspect** selected device (UUIDs, raw payloads, what it claims to be) |
| f | cycle filter (all / flagged / by device type) |
| n | mark "I moved to a new place" (helps following detection) |
| i | ignore selected device for this session |
| b | toggle terminal bell |
| `[` `]` | lingering RSSI threshold −/+ 2 dBm |
| `-` `=` | lingering time −/+ 30 s |
| q / Ctrl-C | quit (memory wiped) |

The table shows name, manufacturer ID + vendor, service UUIDs, smoothed RSSI, estimated distance in **feet**,
first/last seen, glasses confidence (possible / likely / strong), a Type label, flags (GLASSES / LINGER / FOLLOW / TRACKER / PRIVACY), and the
device **fingerprint** (FP).

### Detections

1. **Smart glasses** — scores manufacturer ID, service UUID, name pattern, and (only as a boost on top of
   another signal) closeness. Meta (0x01AB, 0x058E), Luxottica (0x0D53), Snap (0x03C2), UUID 0xFD5F by default.
   A manufacturer ID alone is only *possible*. False-positive guards: Quest/Oculus names are excluded, Apple
   0x004C is never flagged on its own, and a device must be seen at least twice.
2. **Unknown + close + lingering** — no recognised vendor, smoothed RSSI above the threshold (default −50 dBm,
   about 3–6 ft with the default calibration) continuously for longer than the time (default 2 min).
3. **Following** — a fingerprint seen in several *different surroundings* during one session. There is no GPS;
   "surroundings" are inferred from how much of the visible device set changes (or press `n`). Fingerprints
   shared by many simultaneous addresses (crowd devices like generic phones) are not flagged.
4. **Locator** — large smoothed RSSI meter, distance in feet, sparkline, and WARMER/COLDER trend. RSSI is
   smoothed with a Kalman filter.
5. **Ignore list** — your own devices, never alerted (see config).

Alerts show as a coloured row (yellow = possible, orange = likely, red = strong) and in the alerts panel;
`--bell` / `b` adds a terminal bell for *likely* and above.

### Device types

Every device gets a **Type** label from a built-in catalog (`catalog.py`): AirTag/Find My, Tile, Google
Find Hub and Samsung SmartTag trackers, smart TVs, computers, phones, watches/bands, earbuds, Oral-B and
other smart toothbrushes, health sensors, Google/Apple/Samsung/Microsoft/Amazon devices, beacons.
Trackers are flagged `TRACKER` and use stricter lingering/following rules (close for 1 min, or seen in
2 surroundings). Toothbrushes and health devices are flagged `PRIVACY`.
Signatures are best-effort; the Samsung SmartTag UUID is unverified and Google's tracker frame is only
partly verified. Add or override rules under `"catalog"` in the config (yours are checked first).

**What this can't tell you:** a Bluetooth advert shows a device exists and what it claims to be. It cannot
show whether its app sends your location or data anywhere. For that, check the app's permissions and
your network traffic.

### Wi-Fi (`--wifi`, `--wifi-only`)

Adds nearby Wi-Fi **access points** (routers, phone hotspots, IoT/camera setup APs) as devices, using the
OS scan tool: `nmcli` on Linux (NetworkManager), `netsh wlan` on Windows, `airport -s` on macOS (removed
in macOS 14.4+, so it may not work there). No monitor mode or root. It cannot see client devices (phones,
laptops) on a network. Detections work the same: an unknown AP that stays very close, or an AP/hotspot
that keeps appearing across places. Your own router will look "lingering": add its FP to `ignore`.
Wi-Fi signal and the feet estimate use the same calibration as BLE, so treat feet as rougher still.
The Wi-Fi parsers are unit-tested against sample output, but have not been run on real hardware.

## Config (optional)

`python main.py --init-config` writes `./anti-gtfo.json` with every default. It is also picked up from the
user config dir (`~/.config/anti-gtfo/config.json`, `~/Library/Application Support/anti-gtfo/config.json`,
`%APPDATA%\anti-gtfo\config.json`), or pass `--config`. Your file is merged over the defaults; **lists
replace** the default list, so copy the whole list when you edit one.

### Add a signature

```json
{
  "glasses": {
    "manufacturers": [
      {"id": "0x01AB", "label": "Meta Platforms", "weight": 35},
      {"id": "0x1234", "label": "Some Glasses Co", "weight": 40}
    ],
    "service_uuids": [{"uuid": "0xFD5F", "label": "Meta service UUID", "weight": 25}],
    "name_patterns": [{"pattern": "xreal|rokid", "label": "AR glasses name", "weight": 30}]
  }
}
```

Score = sum of matching signals (+10 if close). Defaults: possible ≥ 30, likely ≥ 55, strong ≥ 75.
Add vendor names with `"vendors": {"0x1234": "Some Glasses Co"}`.

### Ignore your own devices

Copy the FP value from the table (or use a name substring):

```json
{ "ignore": ["a1b2c3d4e5", "name:my watch"] }
```

### Distance calibration

`rssi_at_1m` (default −55) and `path_loss_exponent` (default 2.2) drive the feet estimate. Put a device
about 3 ft away, read the dBm, and adjust `rssi_at_1m` until the distance looks right for *your* adapter.

## Limitations

- **RSSI is approximate.** Walls, bodies, pockets, antennas and orientation shift it by 10+ dB. Distance in
  feet is a rough estimate, not a measurement. The locator's *trend* is more trustworthy than its number.
- **Detection is not proof of recording.** A match means "a device advertises like smart glasses", nothing more.
  Many Meta-ID devices are not glasses, and glasses can be off or idle.
- **Devices that do not advertise will not appear** — including glasses that are powered off, recording
  devices that are not Bluetooth, and Bluetooth devices that are connected and silent.
- Fingerprints can collide (identical devices share one) or split (a device that changes its payload/name).
  Apple/Samsung/Microsoft are fingerprinted by company ID only because their payloads vary per advert.
- Following detection is a heuristic without location data and will miss a follower who stays out of range. "Surroundings" are guessed from how the visible device set changes; press `n` to mark a move yourself.
- Default scanning is BLE *active* mode (sends scan requests to read names; still no connections). `--passive`
  uses bleak's passive mode, which is not supported on macOS and needs a recent BlueZ on Linux.

## Layout

```
main.py          entry point         engine.py     adverts → tracks → detectors → alerts
config.py        defaults + JSON     alerts.py     alert dedupe/history
ui.py            rich UI + keys      models.py     Advert, fingerprint, Kalman, distance
scanner/         Source interface; ble.py (bleak), wifi.py (AP scan), sim.py (--demo)
detectors/       Detector interface; glasses, lingering, following
survey.py, triangulation.py   v2 stubs (not imported anywhere yet)
tests/           pytest tests/
```

To add a source (e.g. Wi-Fi), implement `scanner.base.Source.run(emit)` and emit `Advert`s; no detector or
UI code changes. To add a detector, subclass `detectors.base.Detector` and register it in
`detectors/__init__.py`.

## Roadmap (v2 stubs)

Client-device Wi-Fi sniffing (needs monitor mode), walk-survey heatmap (`survey.py`), multi-ESP32 triangulation (`triangulation.py`).

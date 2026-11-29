"""Built-in device catalog: rules that label what a device *claims to be*.

Rules are matched in order (first match wins); all fields set on a rule must match.
Add your own under "catalog" in the config (yours are checked first).

Fields: manufacturer_id, apple_type, service_uuid, service_data_uuid, service_data_prefix
(hex), name_pattern (regex) — each may be a single value or a list (any-of).
risk: "tracker" (location tracker), "privacy" (data-collecting personal device), "none".

Signatures are best-effort from public sources; labelled "unverified" where not confirmed.
"""
from __future__ import annotations

TRACK_NOTE = ("Location tracker. If it is not yours and keeps showing up near you, treat it as "
              "possible unwanted tracking: check bags/car/clothing, and use the locator.")
TOOTH_NOTE = ("Connected personal-care device. A BLE advert only shows it exists; this tool cannot see "
              "what its app does with location or data. Review the app's permissions and what it "
              "sends over the network.")
HEALTH_NOTE = ("Connected health device. Advert shows presence only; check the companion app's "
               "permissions and data sharing.")


def R(label: str, kind: str, risk: str = "none", note: str = "", **match) -> dict:
    return {"label": label, "kind": kind, "risk": risk, "note": note, **match}


DEFAULT_CATALOG: list[dict] = [
    # --- location trackers --------------------------------------------------
    R("Apple Find My tracker (AirTag or compatible)", "tracker", "tracker",
      TRACK_NOTE + " Seen mainly when the tag is away from its owner.", apple_type=0x12),
    R("Tile tracker", "tracker", "tracker", TRACK_NOTE, service_uuid="FEED"),
    R("Google Find Hub tracker (likely)", "tracker", "tracker",
      TRACK_NOTE + " Matched on the Eddystone-FMDN frame; format only partly verified.",
      service_data_uuid="FEAA", service_data_prefix=["40", "41"]),
    R("Samsung SmartTag (unverified UUID)", "tracker", "tracker",
      TRACK_NOTE + " UUID 0xFD5A is unverified; confirm with a capture.", service_uuid="FD5A"),
    R("Tracker tag (by name)", "tracker", "tracker", TRACK_NOTE,
      name_pattern=r"chipolo|pebblebee|smarttag|airtag|cube ?tracker|find ?my"),
    # --- glasses / VR -----------------------------------------------------------
    R("Meta Quest headset", "vr", name_pattern=r"quest|oculus|\brift\b"),
    R("Snap Spectacles", "glasses", manufacturer_id=0x03C2),
    R("Luxottica eyewear (Ray-Ban/Oakley)", "glasses", manufacturer_id=0x0D53),
    R("Smart glasses (by name)", "glasses", name_pattern=r"ray-?ban|oakley|spectacles|meta\s*(ai|glasses)"),
    R("Meta device (glasses, headset or other)", "other", manufacturer_id=[0x01AB, 0x058E]),
    R("Meta device (service UUID)", "other", service_uuid="FD5F"),
    # --- personal care / health (privacy-relevant) -------------------------------
    R("Oral-B smart toothbrush", "personal-care", "privacy", TOOTH_NOTE, manufacturer_id=0x00DC),
    R("Smart toothbrush (by name)", "personal-care", "privacy", TOOTH_NOTE,
      name_pattern=r"oral-?b|sonicare|oclean|colgate|kolibree|playbrush|\bquip\b|tooth ?brush"),
    R("Health sensor (scale / BP / glucose / thermometer)", "health", "privacy", HEALTH_NOTE,
      service_uuid=["181D", "1810", "1808", "1809"]),
    # --- Apple Continuity types ------------------------------------------------------
    R("Apple AirPods / Beats", "audio", apple_type=0x07),
    R("Apple Watch (likely)", "wearable", apple_type=0x0B),
    R("AirPlay target (Apple TV / HomePod / smart TV)", "tv", apple_type=0x09),
    R("Apple iBeacon", "beacon", apple_type=0x02),
    # --- by name (before generic vendor rules) --------------------------------------
    R("Smart TV / streamer", "tv",
      name_pattern=r"\[tv\]|\[av\]|\[lg\]|webos|fire ?tv|\broku\b|bravia|vizio|hisense|android ?tv|google ?tv|chromecast|apple ?tv|samsung.*series"),
    R("Smartwatch / fitness band", "wearable",
      name_pattern=r"apple ?watch|galaxy ?(watch|fit)|pixel ?watch|fitbit|amazfit|mi ?(smart )?band|zepp|forerunner|\bvenu\b|fenix|vivo(active|smart|fit)|instinct|\bwhoop\b|\boura\b|\bpolar\b|suunto|\bcoros\b|^(charge|versa|inspire|luxe|sense) ?\d"),
    R("Earbuds / headphones / speaker", "audio",
      name_pattern=r"airpods|beats|\bbuds\b|wh-1000|wf-1000|jabra|soundcore|\bjbl\b|\bbose\b|sennheiser|sonos"),
    R("Computer (by name)", "computer",
      name_pattern=r"macbook|imac|mac ?(mini|studio|pro)|surface|thinkpad|chromebook|desktop-|laptop-|zenbook|pavilion|\bxps\b|latitude"),
    R("Smart-home device (by name)", "smart-home",
      name_pattern=r"\b(nest|google home|alexa|wyze|govee|eufy|philips hue)\b"),
    R("Phone / tablet (by name)", "phone",
      name_pattern=r"iphone|ipad|pixel ?\d|galaxy ?(s|a|z|note)\d+|oneplus|redmi|\bpoco\b"),
    # --- generic by vendor ----------------------------------------------------------------
    R("Garmin device (watch / GPS / bike)", "wearable", manufacturer_id=0x0087),
    R("Amazfit / Mi Band / Huami wearable", "wearable", manufacturer_id=0x0157),
    R("Apple device (iPhone / iPad / Mac)", "phone", manufacturer_id=0x004C),
    R("Samsung device (phone / TV / watch / tag)", "other", manufacturer_id=0x0075),
    R("Google device (Android / Pixel / Nest / Chromecast)", "other", manufacturer_id=0x00E0),
    R("Microsoft device (Windows PC / Xbox / Surface)", "computer", manufacturer_id=0x0006),
    R("Amazon device (Echo / Fire / Ring / Sidewalk)", "smart-home", manufacturer_id=0x0171),
    R("Xiaomi device (band / phone / IoT)", "other", manufacturer_id=0x038F),
    R("Huawei device (phone / watch / band)", "other", manufacturer_id=0x027D),
    R("Sony device (audio / TV / camera)", "other", manufacturer_id=0x012D),
    R("Bose audio", "audio", manufacturer_id=0x009E),
    # --- by standard service ----------------------------------------------------------------
    R("Google Fast Pair accessory (often earbuds)", "audio", service_uuid="FE2C"),
    R("Eddystone beacon", "beacon", service_uuid="FEAA"),
    R("HID device (keyboard / mouse / remote / gamepad)", "input", service_uuid="1812"),
    R("Heart-rate / fitness sensor", "wearable", service_uuid=["180D", "1826", "1816", "1814"]),
    R("Environmental sensor", "smart-home", service_uuid="181A"),
]

STANDARD_UUIDS = {
    "1800": "Generic Access", "1801": "Generic Attribute", "1802": "Immediate Alert",
    "1803": "Link Loss", "1804": "Tx Power", "1808": "Glucose", "1809": "Health Thermometer",
    "180A": "Device Information", "180D": "Heart Rate", "180F": "Battery", "1810": "Blood Pressure",
    "1812": "HID", "1814": "Running Speed/Cadence", "1816": "Cycling Speed/Cadence",
    "181A": "Environmental Sensing", "181C": "User Data", "181D": "Weight Scale",
    "1826": "Fitness Machine", "FEAA": "Eddystone", "FEED": "Tile", "FE2C": "Google Fast Pair",
    "FD5F": "Meta", "FD5A": "Samsung (unverified)",
}

APPLE_TYPES = {
    0x02: "iBeacon", 0x03: "AirPrint", 0x05: "AirDrop", 0x06: "HomeKit", 0x07: "Proximity Pairing (AirPods)",
    0x08: "Hey Siri", 0x09: "AirPlay Target", 0x0A: "AirPlay Source", 0x0B: "Magic Switch (Watch)",
    0x0C: "Handoff", 0x0D: "Tethering Target", 0x0E: "Tethering Source", 0x0F: "Nearby Action",
    0x10: "Nearby Info", 0x12: "Find My",
}

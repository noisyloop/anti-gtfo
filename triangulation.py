"""v2 STUB: multi-ESP32 triangulation.

Idea: several ESP32 nodes stream (fingerprint, RSSI, node_id) to a `Source`;
a solver fuses per-node distances into a 2D position estimate.
"""
from __future__ import annotations


class Triangulator:
    def __init__(self, node_positions: dict[str, tuple[float, float]]) -> None:
        raise NotImplementedError("Multi-ESP32 triangulation is planned for v2")

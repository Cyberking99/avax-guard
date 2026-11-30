"""Avalanche-native Slither security detectors."""

from __future__ import annotations

from slither.detectors.abstract_detector import AbstractDetector

from avax_guard.detectors.icm_unprotected_receiver import ICMUnprotectedReceiver

ALL_DETECTORS: list[type[AbstractDetector]] = [
    ICMUnprotectedReceiver,
]

__all__ = [
    "ALL_DETECTORS",
    "ICMUnprotectedReceiver",
]

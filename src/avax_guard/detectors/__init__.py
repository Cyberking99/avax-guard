"""Avalanche-native Slither security detectors."""

from __future__ import annotations

from slither.detectors.abstract_detector import AbstractDetector

from avax_guard.detectors.icm_unprotected_receiver import ICMUnprotectedReceiver
from avax_guard.detectors.icm_unvalidated_origin import ICMUnvalidatedOrigin

ALL_DETECTORS: list[type[AbstractDetector]] = [
    ICMUnprotectedReceiver,
    ICMUnvalidatedOrigin,
]

__all__ = [
    "ALL_DETECTORS",
    "ICMUnprotectedReceiver",
    "ICMUnvalidatedOrigin",
]

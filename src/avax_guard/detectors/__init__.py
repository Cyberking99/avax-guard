"""Avalanche-native Slither security detectors."""

from __future__ import annotations

from slither.detectors.abstract_detector import AbstractDetector

from avax_guard.detectors.icm_unprotected_receiver import ICMUnprotectedReceiver
from avax_guard.detectors.icm_unvalidated_origin import ICMUnvalidatedOrigin
from avax_guard.detectors.p256_malleability_or_return import P256MalleabilityOrReturn
from avax_guard.detectors.precompile_unprotected_admin import PrecompileUnprotectedAdmin
from avax_guard.detectors.warp_unchecked_verified_msg import WarpUncheckedVerifiedMessage

ALL_DETECTORS: list[type[AbstractDetector]] = [
    ICMUnprotectedReceiver,
    ICMUnvalidatedOrigin,
    WarpUncheckedVerifiedMessage,
    PrecompileUnprotectedAdmin,
    P256MalleabilityOrReturn,
]

__all__ = [
    "ALL_DETECTORS",
    "ICMUnprotectedReceiver",
    "ICMUnvalidatedOrigin",
    "P256MalleabilityOrReturn",
    "PrecompileUnprotectedAdmin",
    "WarpUncheckedVerifiedMessage",
]

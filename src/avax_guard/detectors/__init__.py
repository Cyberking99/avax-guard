"""Avalanche-native Slither security detectors."""

from __future__ import annotations

from slither.detectors.abstract_detector import AbstractDetector

ALL_DETECTORS: list[type[AbstractDetector]] = []

__all__ = ["ALL_DETECTORS"]

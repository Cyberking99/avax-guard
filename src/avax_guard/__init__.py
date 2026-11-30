"""avax-guard: Avalanche-native Slither security detector plugin."""

from __future__ import annotations

from slither.detectors.abstract_detector import AbstractDetector
from slither.printers.abstract_printer import AbstractPrinter

from avax_guard.detectors import ALL_DETECTORS

__version__ = "0.1.0"


def make_plugin() -> tuple[list[type[AbstractDetector]], list[type[AbstractPrinter]]]:
    """Slither entry point (`slither_analyzer.plugin`) returning detectors and printers."""
    return list(ALL_DETECTORS), []


__all__ = ["ALL_DETECTORS", "__version__", "make_plugin"]

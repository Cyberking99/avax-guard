"""Tests for Slither plugin registration and entry-point discovery."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from slither.detectors.abstract_detector import AbstractDetector

from avax_guard import ALL_DETECTORS, make_plugin


def test_make_plugin_returns_valid_tuple() -> None:
    detectors, printers = make_plugin()
    assert isinstance(detectors, list)
    assert isinstance(printers, list)
    assert detectors == list(ALL_DETECTORS)
    assert all(issubclass(d, AbstractDetector) for d in detectors)


def test_slither_cli_discovers_plugin() -> None:
    slither_bin = Path(sys.executable).parent / "slither"
    proc = subprocess.run(
        [str(slither_bin), "--list-detectors"],
        capture_output=True,
        text=True,
        check=True,
    )
    for detector in ALL_DETECTORS:
        assert detector.ARGUMENT in proc.stdout

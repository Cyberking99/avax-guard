"""Tests for avax-icm-unprotected-receiver detector."""

from __future__ import annotations

from avax_guard.detectors.icm_unprotected_receiver import ICMUnprotectedReceiver
from tests.conftest import SAFE_DIR, VULNERABLE_DIR, run_detector_on_file


def test_detects_unprotected_icm_receiver() -> None:
    findings = run_detector_on_file(
        VULNERABLE_DIR / "VulnerableICMReceiver.sol",
        ICMUnprotectedReceiver,
    )
    assert len(findings) == 1
    assert findings[0]["check"] == "avax-icm-unprotected-receiver"
    assert "VulnerableICMReceiver.receiveTeleporterMessage" in findings[0]["description"]


def test_no_false_positives_on_safe_icm_receivers() -> None:
    findings = run_detector_on_file(
        SAFE_DIR / "SafeICMReceiver.sol",
        ICMUnprotectedReceiver,
    )
    assert findings == []

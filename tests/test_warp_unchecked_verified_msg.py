"""Tests for avax-warp-unchecked-verified-msg detector."""

from __future__ import annotations

from avax_guard.detectors.warp_unchecked_verified_msg import WarpUncheckedVerifiedMessage
from tests.conftest import SAFE_DIR, VULNERABLE_DIR, run_detector_on_file


def test_detects_unchecked_warp_messages() -> None:
    findings = run_detector_on_file(
        VULNERABLE_DIR / "VulnerableWarpConsumer.sol",
        WarpUncheckedVerifiedMessage,
    )
    assert len(findings) == 3
    descriptions = "\n".join(f["description"] for f in findings)
    assert "VulnerableWarpDiscardsValid.consume" in descriptions
    assert "VulnerableWarpIgnoresValid.consume" in descriptions
    assert "VulnerableWarpNoOriginCheck.consume" in descriptions


def test_no_false_positives_on_safe_warp_consumers() -> None:
    findings = run_detector_on_file(
        SAFE_DIR / "SafeWarpConsumer.sol",
        WarpUncheckedVerifiedMessage,
    )
    assert findings == []

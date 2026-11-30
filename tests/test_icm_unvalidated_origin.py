"""Tests for avax-icm-unvalidated-origin detector."""

from __future__ import annotations

from avax_guard.detectors.icm_unvalidated_origin import ICMUnvalidatedOrigin
from tests.conftest import SAFE_DIR, VULNERABLE_DIR, run_detector_on_file


def test_detects_unvalidated_and_partial_icm_origin() -> None:
    findings = run_detector_on_file(
        VULNERABLE_DIR / "VulnerableICMOrigin.sol",
        ICMUnvalidatedOrigin,
    )
    assert len(findings) == 2
    descriptions = "\n".join(f["description"] for f in findings)
    assert "VulnerableICMNoOriginCheck._receiveTeleporterMessage" in descriptions
    assert "VulnerableICMPartialOriginCheck._receiveTeleporterMessage" in descriptions


def test_no_false_positives_on_safe_icm_origin() -> None:
    findings = run_detector_on_file(
        SAFE_DIR / "SafeICMOrigin.sol",
        ICMUnvalidatedOrigin,
    )
    assert findings == []

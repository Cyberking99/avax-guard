"""Tests for avax-p256-malleability-or-return detector (Granite ACP-204)."""

from __future__ import annotations

from avax_guard.detectors.p256_malleability_or_return import P256MalleabilityOrReturn
from tests.conftest import SAFE_DIR, VULNERABLE_DIR, run_detector_on_file


def test_detects_unsafe_p256_precompile_usage() -> None:
    findings = run_detector_on_file(
        VULNERABLE_DIR / "VulnerableP256Verifier.sol",
        P256MalleabilityOrReturn,
    )
    assert len(findings) == 2
    descriptions = "\n".join(f["description"] for f in findings)
    assert "VulnerableP256OnlyChecksSuccess.verifyPasskey" in descriptions
    assert "discards `staticcall` returndata" in descriptions
    assert "VulnerableP256Malleable.verifyPasskey" in descriptions
    assert "s <= N/2" in descriptions


def test_no_false_positives_on_safe_p256_verifiers() -> None:
    findings = run_detector_on_file(
        SAFE_DIR / "SafeP256Verifier.sol",
        P256MalleabilityOrReturn,
    )
    assert findings == []

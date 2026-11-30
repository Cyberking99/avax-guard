"""Tests for avax-precompile-unprotected-admin detector."""

from __future__ import annotations

from avax_guard.detectors.precompile_unprotected_admin import PrecompileUnprotectedAdmin
from tests.conftest import SAFE_DIR, VULNERABLE_DIR, run_detector_on_file


def test_detects_unprotected_subnet_evm_precompiles() -> None:
    findings = run_detector_on_file(
        VULNERABLE_DIR / "VulnerablePrecompileAdmin.sol",
        PrecompileUnprotectedAdmin,
    )
    assert len(findings) == 3
    descriptions = "\n".join(f["description"] for f in findings)
    assert "VulnerableGasFaucet.mintGas" in descriptions
    assert "NativeMinter.mintNativeCoin" in descriptions
    assert "VulnerableAllowListManager.whitelist" in descriptions
    assert "TxAllowList.setEnabled" in descriptions
    assert "VulnerableAllowListManager.updateRewardRecipient" in descriptions
    assert "RewardManager.setRewardAddress" in descriptions


def test_no_false_positives_on_safe_precompile_governor() -> None:
    findings = run_detector_on_file(
        SAFE_DIR / "SafePrecompileAdmin.sol",
        PrecompileUnprotectedAdmin,
    )
    assert findings == []

"""End-to-end tests for the avax-guard CLI and full Foundry project scanning."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from avax_guard import ALL_DETECTORS
from tests.conftest import REPO_ROOT, SAFE_DIR, VULNERABLE_DIR

AVAX_GUARD_BIN = Path(sys.executable).parent / "avax-guard"


def test_cli_list_displays_all_detectors() -> None:
    proc = subprocess.run(
        [str(AVAX_GUARD_BIN), "list"],
        capture_output=True,
        text=True,
        check=True,
    )
    for det in ALL_DETECTORS:
        assert det.ARGUMENT in proc.stdout


def test_cli_scan_flags_vulnerable_contract() -> None:
    proc = subprocess.run(
        [
            str(AVAX_GUARD_BIN),
            "scan",
            str(VULNERABLE_DIR / "VulnerableICMReceiver.sol"),
            "--",
            "--compile-force-framework",
            "solc",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    combined = proc.stdout + proc.stderr
    assert proc.returncode != 0
    assert "VulnerableICMReceiver.receiveTeleporterMessage" in combined


def test_cli_scan_passes_on_safe_contract() -> None:
    proc = subprocess.run(
        [
            str(AVAX_GUARD_BIN),
            "scan",
            str(SAFE_DIR / "SafeICMReceiver.sol"),
            "--",
            "--compile-force-framework",
            "solc",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0


def test_cli_scan_full_foundry_corpus(tmp_path: Path) -> None:
    report_path = tmp_path / "foundry-report.json"
    proc = subprocess.run(
        [
            str(AVAX_GUARD_BIN),
            "scan",
            str(REPO_ROOT / "contracts"),
            "--json",
            str(report_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    report = json.loads(report_path.read_text())
    assert report["success"] is True

    detectors = report["results"]["detectors"]
    # 1 (ICMReceiver) + 2 (ICMOrigin) + 3 (Warp) + 3 (PrecompileAdmin) + 2 (P256) = 11
    assert len(detectors) == 11

    checks_found = {d["check"] for d in detectors}
    assert checks_found == {det.ARGUMENT for det in ALL_DETECTORS}

    # Ensure zero false positives across every contract in contracts/src/safe/
    for finding in detectors:
        assert "src/safe/" not in finding["description"], (
            f"Unexpected false positive in safe contract: {finding['description']}"
        )

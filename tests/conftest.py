"""Shared pytest fixtures and Slither runner helpers."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from typing import Any

from slither.detectors.abstract_detector import AbstractDetector
from slither.slither import Slither

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTRACTS_SRC = REPO_ROOT / "contracts" / "src"
VULNERABLE_DIR = CONTRACTS_SRC / "vulnerable"
SAFE_DIR = CONTRACTS_SRC / "safe"


def _resolve_solc_binary() -> str:
    venv_solc = Path(sys.executable).parent / "solc"
    if venv_solc.exists():
        return str(venv_solc)
    return shutil.which("solc") or "solc"


def run_detector_on_file(
    sol_path: Path,
    detector_cls: type[AbstractDetector],
) -> list[dict[str, Any]]:
    """Run a single Slither detector against a Solidity file and return its results."""
    slither = Slither(
        str(sol_path),
        solc=_resolve_solc_binary(),
        compile_force_framework="solc",
        solc_remaps=[f"interfaces/={CONTRACTS_SRC / 'interfaces'}/"],
    )
    slither.register_detector(detector_cls)
    raw_results = slither.run_detectors()
    findings: list[dict[str, Any]] = []
    for detector_results in raw_results:
        findings.extend(detector_results)
    return findings

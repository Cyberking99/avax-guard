"""Ergonomic CLI wrapper around Slither for Avalanche security scanning."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

from avax_guard import ALL_DETECTORS, __version__


def _resolve_binary(name: str) -> str:
    venv_bin = Path(sys.executable).parent / name
    if venv_bin.exists():
        return str(venv_bin)
    return shutil.which(name) or name


def _cmd_list() -> int:
    header = f"{'Detector':<36} {'Impact':<10} {'Confidence':<12} Description"
    print(header)
    print("-" * len(header))
    for det in ALL_DETECTORS:
        print(
            f"{det.ARGUMENT:<36} "
            f"{det.IMPACT.name.title():<10} "
            f"{det.CONFIDENCE.name.title():<12} "
            f"{det.HELP}"
        )
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    slither_bin = _resolve_binary("slither")
    detectors = args.detectors or ",".join(d.ARGUMENT for d in ALL_DETECTORS)

    cmd: list[str] = [slither_bin, args.target, "--detect", detectors]

    if args.json:
        cmd.extend(["--json", args.json])
    if args.sarif:
        cmd.extend(["--sarif", args.sarif])

    extra = list(args.slither_args or [])
    if extra and extra[0] == "--":
        extra = extra[1:]

    # Prefer the venv's solc binary for direct .sol targets if caller didn't override --solc
    target_path = Path(args.target)
    if target_path.suffix == ".sol" and "--solc" not in extra:
        venv_solc = Path(sys.executable).parent / "solc"
        if venv_solc.exists():
            cmd.extend(["--solc", str(venv_solc)])

    cmd.extend(extra)

    env = dict(os.environ)
    venv_dir = str(Path(sys.executable).parent)
    env["PATH"] = f"{venv_dir}{os.pathsep}{env.get('PATH', '')}"

    proc = subprocess.run(cmd, check=False, env=env)
    return proc.returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="avax-guard",
        description="Avalanche-native Slither security scanner (ICM, Warp, Subnet-EVM, Granite).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"avax-guard {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "list",
        help="List all registered Avalanche security detectors.",
    )

    scan_parser = subparsers.add_parser(
        "scan",
        help="Run avax-guard Slither detectors against a Solidity file or Foundry/Hardhat project.",
    )
    scan_parser.add_argument(
        "target",
        help="Path to a Solidity file or project root (e.g., `.` or `contracts/`).",
    )
    scan_parser.add_argument(
        "--detectors",
        default=None,
        help="Comma-separated list of detector IDs (defaults to all avax-* detectors).",
    )
    scan_parser.add_argument(
        "--json",
        default=None,
        help="Write Slither JSON findings to the specified file path (or `-` for stdout).",
    )
    scan_parser.add_argument(
        "--sarif",
        default=None,
        help="Write SARIF report to the specified file path.",
    )
    scan_parser.add_argument(
        "slither_args",
        nargs=argparse.REMAINDER,
        help="Additional arguments forwarded directly to Slither (prefix with `--`).",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "list":
        return _cmd_list()
    if args.command == "scan":
        return _cmd_scan(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

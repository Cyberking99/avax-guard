# Roadmap

`avax-guard` is developed openly under the MIT License as a public-good security toolkit for Avalanche L1 and C-Chain builders.

## Phase Overview

| Phase | Target Timeline | Key Deliverables |
| :--- | :--- | :--- |
| **v0.1.0 (Shipped)** | Complete | Native Slither plugin, SlithIR dataflow engine, 5 High-severity detectors (`ICM`, `Warp`, `Subnet-EVM Precompiles`, `Granite ACP-204`), CLI wrapper, Foundry vulnerable/safe benchmark corpus (11/11 recall, 0 FP), GitHub Actions CI, MkDocs documentation site |
| **Milestone 1** | Weeks 1–2 | Complete all **15 Slither detectors** (adding remaining ICM rules, 4 ICTT detectors, and 2 ACP-99 Validator Manager detectors) + paired Foundry benchmark fixtures + PyPI `v1.0.0` release (`pip install avax-guard`) |
| **Milestone 2** | Weeks 3–4 | Companion zero-compile **Semgrep YAML ruleset** (`rules/`) with unit tests + reusable **GitHub Action** (`uses: Cyberking99/avax-guard@v1`) with SARIF Code Scanning upload and PR diff annotations |
| **Milestone 3** | Week 5 | Real-world precision/recall benchmark across **10+ public Avalanche ICM/ICTT/L1 repositories** (tuning false-positive rate `< 5%`), full 15-detector documentation wiki, and Avalanche Builder Hub integration guide |

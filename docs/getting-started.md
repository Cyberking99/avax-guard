# Getting Started

## Prerequisites

* Python **3.10+**
* `solc` (`solc-select` recommended) and/or **Foundry** (`forge`) / **Hardhat**

---

## Installation

```bash
git clone https://github.com/Cyberking99/avax-guard.git
cd avax-guard
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
solc-select install 0.8.24 && solc-select use 0.8.24
```

!!! tip "Automatic Slither Plugin Registration"
    Installing `avax-guard` registers the `slither_analyzer.plugin` entry point automatically. Any `slither` command run in the same Python environment discovers all `avax-*` detectors natively.

---

## CLI Usage

### List installed Avalanche detectors

```bash
avax-guard list
```

### Scan a Foundry or Hardhat project

```bash
avax-guard scan path/to/foundry-project
```

### Scan a single Solidity file

```bash
avax-guard scan contracts/src/MyICMReceiver.sol -- --compile-force-framework solc
```

### Export JSON or SARIF for CI

```bash
avax-guard scan contracts/ --json report.json --sarif report.sarif
```

### Run specific detectors directly through `slither`

```bash
slither contracts/ --detect avax-icm-unprotected-receiver,avax-icm-unvalidated-origin
```

---

## Running in GitHub Actions

Add a step to your existing Foundry workflow:

```yaml
- name: Run avax-guard Avalanche security checks
  run: |
    pip install git+https://github.com/Cyberking99/avax-guard.git
    avax-guard scan . --sarif avax-guard.sarif
```

*(A dedicated reusable GitHub Action with automatic PR diff annotations and companion Semgrep rules is planned in [Milestone 2](roadmap.md).)*

---

## Running the Local Benchmark Suite

`avax-guard` ships a compiling Foundry corpus under `contracts/src/vulnerable/` and `contracts/src/safe/`:

```bash
(cd contracts && forge build)
pytest -v
```

# avax-guard

[![CI](https://github.com/Cyberking99/avax-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Cyberking99/avax-guard/actions/workflows/ci.yml)
[![Docs](https://github.com/Cyberking99/avax-guard/actions/workflows/docs.yml/badge.svg)](https://cyberking99.github.io/avax-guard/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

**Documentation:** [https://cyberking99.github.io/avax-guard/](https://cyberking99.github.io/avax-guard/)

**Avalanche-native static security analyzer for [Slither](https://github.com/crytic/slither)** — purpose-built to catch Avalanche-specific smart contract vulnerabilities across **ICM / Teleporter**, **Avalanche Warp Messaging (AWM)**, **Interchain Token Transfer (ICTT)**, **ACP-99 Validator Managers**, **Subnet-EVM Stateful Precompiles**, and **Granite (`ACP-204` / `P256Verify`)**.

---

## Why `avax-guard`?

Standard EVM static analyzers check generic Solidity patterns (reentrancy, unchecked sends) but have **zero awareness of Avalanche's protocol primitives**. Builders deploying across custom **Avalanche L1s**, **Teleporter**, and **Granite** routinely ship subtle, high-severity bugs that pass default Slither scans cleanly:

* Implementing `ITeleporterReceiver.receiveTeleporterMessage` without restricting `msg.sender` to `TeleporterMessenger` / `TeleporterRegistry`.
* Restricting `msg.sender` via `TeleporterRegistryApp`, yet forgetting to validate `sourceBlockchainID` or `originSenderAddress`.
* Calling the `IWarpMessenger` precompile (`0x0200...0005`) directly and ignoring the `bool valid` return flag (the precompile returns `(empty, false)` instead of reverting).
* Exposing unprotected functions that reach Subnet-EVM stateful precompiles (`NativeMinter`, `TxAllowList`, `FeeManager`, `RewardManager`, `ContractDeployerAllowList`).
* Calling Granite's native `P256Verify` (`ACP-204`, `0x0100`) precompile and checking only `staticcall` success `ok` (which is `true` even on invalid signatures!) or omitting `s <= N/2` malleability protection.

`avax-guard` complements Ava Labs' official ecosystem tools (`icm-trace`, `interchain-kit`, `platform-cli`, and Avalanche's security audit subsidy program) by catching these Avalanche-specific bugs in CI **before contracts ever reach testnet or auditors**.

---

## Installation

Requires Python 3.10+ and `solc` (or Foundry/Hardhat for project targets).

```bash
git clone https://github.com/Cyberking99/avax-guard.git
cd avax-guard
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
solc-select install 0.8.24 && solc-select use 0.8.24
```

`avax-guard` registers natively via Python's `slither_analyzer.plugin` entry point — once installed in the same environment as Slither, all `avax-*` detectors are automatically discovered by the standard `slither` CLI.

---

## Quickstart

### 1. List available Avalanche detectors
```bash
avax-guard list
```
```text
Detector                             Impact     Confidence   Description
------------------------------------------------------------------------
avax-icm-unprotected-receiver        High       High         Avalanche ICM receiveTeleporterMessage missing TeleporterMessenger caller check
avax-icm-unvalidated-origin          High       High         Avalanche ICM handler missing sourceBlockchainID or originSenderAddress validation
avax-warp-unchecked-verified-msg     High       High         Direct IWarpMessenger call ignores `valid` flag or omits Warp origin checks
avax-precompile-unprotected-admin    High       High         Unprotected call to Avalanche Subnet-EVM stateful precompile (NativeMinter/AllowList/Fee/Reward)
avax-p256-malleability-or-return     High       High         Granite ACP-204 P256Verify (0x100) missing s <= N/2 check or unsafe returndata handling
```

### 2. Scan a Foundry / Hardhat project or Solidity file
```bash
# Using the avax-guard CLI wrapper
avax-guard scan contracts/
avax-guard scan contracts/ --sarif results.sarif --json results.json

# Or directly through Slither's native plugin discovery
slither contracts/ --detect avax-icm-unprotected-receiver,avax-icm-unvalidated-origin,avax-warp-unchecked-verified-msg,avax-precompile-unprotected-admin,avax-p256-malleability-or-return
```

### 3. Run the benchmark & test suite
```bash
(cd contracts && forge build)
pytest -v
```
Every detector is verified against paired vulnerable (`contracts/src/vulnerable/`) and remediated (`contracts/src/safe/`) Foundry contracts — currently **11/11 planted vulnerabilities detected with 0 false positives** across all safe fixtures.

---

## Shipped Detectors (`v0.1.0`)

### `avax-icm-unprotected-receiver`
* **Impact / Confidence:** High / High
* **What it detects:** `ITeleporterReceiver.receiveTeleporterMessage(bytes32,address,bytes)` implementations that do not restrict `msg.sender` to `TeleporterMessenger` or `TeleporterRegistry` (and do not inherit from `TeleporterRegistryApp` / `TeleporterOwnerUpgradeable`).
* **Remediation:** Inherit `TeleporterRegistryApp` and override `_receiveTeleporterMessage`, or enforce `require(msg.sender == address(teleporterMessenger))`.

### `avax-icm-unvalidated-origin`
* **Impact / Confidence:** High / High
* **What it detects:** `receiveTeleporterMessage` / `_receiveTeleporterMessage` handlers that write state or execute external calls without validating **both** `sourceBlockchainID` and `originSenderAddress` (tracked via SlithIR dataflow through comparisons, mapping lookups, and internal helpers).
* **Remediation:** Maintain an allowlist such as `mapping(bytes32 => address) trustedRemotes` and require `trustedRemotes[sourceBlockchainID] == originSenderAddress && originSenderAddress != address(0)`.

### `avax-warp-unchecked-verified-msg`
* **Impact / Confidence:** High / High
* **What it detects:** Direct calls to `IWarpMessenger` (`0x0200000000000000000000000000000000000005`) via `getVerifiedWarpMessage(uint32)` or `getVerifiedWarpBlockHash(uint32)` that discard or fail to guard on the returned `bool valid` flag, or omit `sourceChainID` / `originSenderAddress` checks before mutating state.
* **Remediation:** Always check `require(valid, ...)`, verify origin fields, and track replay hashes — or use `TeleporterMessenger`.

### `avax-precompile-unprotected-admin`
* **Impact / Confidence:** High / High
* **What it detects:** Unprotected external/public entrypoints (including via transitive internal helpers) calling privileged Subnet-EVM stateful precompile functions (`mintNativeCoin`, `setAdmin`, `setManager`, `setEnabled`, `setNone`, `setFeeConfig`, `setRewardAddress`, `allowFeeRecipients`, `disableRewards`) on `0x0200...0000`–`0x0200...0004`.
* **Remediation:** Restrict all reachable entrypoints with `onlyOwner`, `AccessControl`, multisig/timelock, or an `IAllowList.readAllowList(msg.sender)` check.

### `avax-p256-malleability-or-return`
* **Impact / Confidence:** High / High
* **What it detects:** Calls to Avalanche Granite's `ACP-204` (`P256Verify`) precompile at `0x0000000000000000000000000000000000000100` that discard or fail to verify 32-byte `staticcall` returndata (`ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1`), or omit the `s <= N/2` check against secp256r1 signature malleability.
* **Remediation:** Reject high-`s` values (`s > 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8`) and verify `ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1`.

---

## Roadmap (Milestones 1–3)

| Milestone | Scope | Planned Detectors / Deliverables |
| :--- | :--- | :--- |
| **v0.1.0 (Shipped)** | Core Slither Plugin PoC | 5 High-severity detectors (`ICM`, `Warp`, `Precompiles`, `Granite ACP-204`), CLI wrapper, Foundry corpus, CI |
| **Milestone 1** | Full 15-Detector Suite + PyPI | `avax-icm-hardcoded-messenger`, `avax-icm-unsafe-registry-access`, `avax-icm-gas-griefing-loop`, `avax-icm-fee-allowance-misuse`, `avax-ictt-unvalidated-remote`, `avax-ictt-send-and-call-trap`, `avax-ictt-nonstandard-erc20`, `avax-ictt-multihop-gas-limit`, `avax-acp99-unprotected-validator-ops`, `avax-acp99-churn-weight-bypass` + PyPI release |
| **Milestone 2** | Semgrep + GitHub Action | Zero-compile Semgrep ruleset (`rules/`), reusable GitHub Action (`uses: Cyberking99/avax-guard@v1`) with SARIF & PR diff annotations |
| **Milestone 3** | Ecosystem Validation & Docs | Benchmark scan across public Avalanche ICM/ICTT/L1 repos (`< 5%` FP rate), complete Detector Wiki, Avalanche Builder Hub integration guide |

---

## License

MIT — see [LICENSE](LICENSE).

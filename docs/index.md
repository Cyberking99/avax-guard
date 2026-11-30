# avax-guard

**Avalanche-native static security analysis for [Slither](https://github.com/crytic/slither).**

`avax-guard` catches high-severity smart contract vulnerabilities unique to the Avalanche stack — **ICM / Teleporter**, **Avalanche Warp Messaging (AWM)**, **Interchain Token Transfer (ICTT)**, **ACP-99 Validator Managers**, **Subnet-EVM Stateful Precompiles**, and **Granite (`ACP-204` / `P256Verify`)** — right inside your local CLI and GitHub CI.

---

## Why `avax-guard`?

Generic EVM static analyzers miss Avalanche-specific protocol invariants:

* **Forged cross-L1 messages:** `receiveTeleporterMessage` without restricting `msg.sender` to `TeleporterMessenger` / `TeleporterRegistry`, or omitting `sourceBlockchainID` / `originSenderAddress` checks.
* **Unchecked Warp precompile reads:** Direct `IWarpMessenger` (`0x0200...0005`) calls that discard or ignore the returned `bool valid` flag (the precompile returns zeroed structs rather than reverting).
* **Hijacked Subnet-EVM precompiles:** Unprotected entrypoints reaching `NativeMinter` (`0x0200...0001`), `TxAllowList` (`0x0200...0002`), `FeeManager` (`0x0200...0003`), `RewardManager` (`0x0200...0004`), or `ContractDeployerAllowList` (`0x0200...0000`).
* **Granite `ACP-204` passkey bypasses:** Calling `P256Verify` (`0x0100`) and checking only `staticcall` success `ok` (which is `true` even on invalid signatures!) or omitting `s <= N/2` malleability enforcement.

`avax-guard` complements Ava Labs' official ecosystem tools (`icm-trace`, `interchain-kit`, `platform-cli`, and Avalanche's Security Audit Subsidy Program) by shifting Avalanche security left into every PR.

---

## Quick Example

```bash
pip install -e .
avax-guard list
avax-guard scan contracts/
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

---

## Architecture

`avax-guard` plugs directly into Slither via Python's `slither_analyzer.plugin` entry point (`make_plugin()`), analyzing compiled Solidity ASTs, CFGs, and **SlithIR** dataflow rather than brittle regex matching:

1. **Intra-procedural SlithIR taint closure (`collect_derived_vars`):** Tracks parameter and return-value flow across mapping `Index` lookups (e.g., `trustedRemotes[sourceBlockchainID] == originSenderAddress`), struct `Member` accesses, and intermediate temporaries.
2. **Inter-procedural reachability (`iter_reachable_functions`):** Follows modifiers and transitive `InternalCall` helpers to eliminate both false negatives (e.g., unprotected entrypoints calling an internal `_mint` helper) and false positives (e.g., origin validation performed inside an internal `_assertTrustedOrigin` helper).
3. **Foundry benchmark verification:** Every detector ships with paired vulnerable and remediated Solidity contracts tested in CI (**11/11 recall, 0 false positives** in `v0.1.0`).

[Get Started](getting-started.md){ .md-button .md-button--primary }
[Browse Detectors](detectors/index.md){ .md-button }

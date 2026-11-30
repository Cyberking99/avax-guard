# Detector Catalog

`avax-guard` targets **15 Avalanche-native vulnerability classes** across ICM/Teleporter, Warp, ICTT, ACP-99 Validator Managers, Subnet-EVM Stateful Precompiles, and Granite (`ACP-204`).

## Shipped in `v0.1.0` (Live & Verified)

| Detector ID | Track | Impact | Confidence | Reference |
| :--- | :--- | :--- | :--- | :--- |
| `avax-icm-unprotected-receiver` | ICM / Teleporter | High | High | [Docs](icm-teleporter.md#avax-icm-unprotected-receiver) |
| `avax-icm-unvalidated-origin` | ICM / Teleporter | High | High | [Docs](icm-teleporter.md#avax-icm-unvalidated-origin) |
| `avax-warp-unchecked-verified-msg` | Warp (`0x0200...0005`) | High | High | [Docs](warp-and-precompiles.md#avax-warp-unchecked-verified-msg) |
| `avax-precompile-unprotected-admin` | Subnet-EVM Precompiles | High | High | [Docs](warp-and-precompiles.md#avax-precompile-unprotected-admin) |
| `avax-p256-malleability-or-return` | Granite `ACP-204` (`0x0100`) | High | High | [Docs](granite-p256.md#avax-p256-malleability-or-return) |

---

## Planned in Milestone 1 (10 Additional Detectors)

| Detector ID | Track | Target Impact | What It Will Detect |
| :--- | :--- | :--- | :--- |
| `avax-icm-hardcoded-messenger` | ICM / Teleporter | Medium | Hardcoded `TeleporterMessenger` address instead of `TeleporterRegistry` lookup |
| `avax-icm-unsafe-registry-access` | ICM / Teleporter | High | Weak/empty `_checkTeleporterRegistryAppAccess()` override or unprotected `minTeleporterVersion` updates |
| `avax-icm-gas-griefing-loop` | ICM / Teleporter | Medium | Unbounded loops / arbitrary external calls inside ICM receivers risking `requiredGasLimit` exhaustion |
| `avax-icm-fee-allowance-misuse` | ICM / Teleporter | Medium | Unsafe ERC-20 relayer fee approvals or zero `requiredGasLimit` in `sendCrossChainMessage` |
| `avax-ictt-unvalidated-remote` | ICTT | High | `receiveTokens` hooks missing `msg.sender == tokenTransferrer`, `sourceBlockchainID`, or `originSenderAddress` checks |
| `avax-ictt-send-and-call-trap` | ICTT | Medium | `IERC20SendAndCallReceiver` / `INativeSendAndCallReceiver` implementations lacking safe fallback recovery |
| `avax-ictt-nonstandard-erc20` | ICTT | Medium | Custom `TokenHome` wrappers assuming exact input amount (fee-on-transfer/rebasing) or decimal mismatches |
| `avax-ictt-multihop-gas-limit` | ICTT | Low/Medium | Multi-hop `SendTokensInput` / `SendAndCallInput` with zero or hardcoded `secondaryGasLimit` |
| `avax-acp99-unprotected-validator-ops` | ACP-99 ValidatorManager | High | Unprotected `initiateValidatorRegistration`, `initiateValidatorWeightUpdate`, or `initiateValidatorRemoval` |
| `avax-acp99-churn-weight-bypass` | ACP-99 ValidatorManager | Medium | Custom PoS/ACP-99 extensions bypassing `churnPeriodSeconds` / `maximumChurnPercentage` or weight bounds |

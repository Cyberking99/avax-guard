# ICM / Teleporter Detectors

Avalanche Interchain Messaging (**ICM**) and **Teleporter** (`ava-labs/icm-services`) allow smart contracts on any Avalanche L1 to exchange authenticated cross-chain messages via Avalanche Warp Messaging (AWM).

---

## `avax-icm-unprotected-receiver`

* **Impact:** High
* **Confidence:** High

### Description

Flags any concrete contract implementing `ITeleporterReceiver.receiveTeleporterMessage(bytes32,address,bytes)` that does **not** restrict `msg.sender` to the canonical `TeleporterMessenger` or a valid `TeleporterRegistry` entry (and does not inherit unmodified from `TeleporterRegistryApp`, `TeleporterOwnerUpgradeable`, or `TeleporterRegistryOwnableApp`).

Without a `msg.sender` check, any external account on the destination Avalanche L1 can invoke `receiveTeleporterMessage` directly with spoofed `sourceBlockchainID` and `originSenderAddress` arguments.

### Vulnerable vs. Safe

=== "Vulnerable"

    ```solidity
    contract VulnerableICMReceiver is ITeleporterReceiver {
        bytes32 public immutable trustedChainID;
        address public immutable trustedSender;
        mapping(address => uint256) public credits;

        function receiveTeleporterMessage(
            bytes32 sourceBlockchainID,
            address originSenderAddress,
            bytes calldata message
        ) external override {
            // BUG: msg.sender is never checked against TeleporterMessenger!
            require(sourceBlockchainID == trustedChainID, "Untrusted chain");
            require(originSenderAddress == trustedSender, "Untrusted sender");
            (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
            credits[recipient] += amount;
        }
    }
    ```

=== "Safe (TeleporterRegistryApp)"

    ```solidity
    contract SafeICMReceiverRegistry is TeleporterRegistryApp {
        bytes32 public immutable trustedChainID;
        address public immutable trustedSender;
        mapping(address => uint256) public credits;

        function _receiveTeleporterMessage(
            bytes32 sourceBlockchainID,
            address originSenderAddress,
            bytes calldata message
        ) internal override {
            require(sourceBlockchainID == trustedChainID, "Untrusted chain");
            require(originSenderAddress == trustedSender, "Untrusted sender");
            (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
            credits[recipient] += amount;
        }
    }
    ```

---

## `avax-icm-unvalidated-origin`

* **Impact:** High
* **Confidence:** High

### Description

Flags `receiveTeleporterMessage` or `_receiveTeleporterMessage` handlers that mutate state or make external calls without validating **both** `sourceBlockchainID` and `originSenderAddress`.

Even when `msg.sender` is properly restricted to `TeleporterMessenger` (e.g., via `TeleporterRegistryApp`), Teleporter relays messages from **any** contract on **any** connected Avalanche L1 unless the destination application enforces an origin allowlist.

`avax-guard` uses an intra-procedural SlithIR dataflow closure (`collect_derived_vars`) plus inter-procedural helper traversal so patterns like `trustedRemotes[sourceBlockchainID] == originSenderAddress` and internal `_assertTrustedOrigin(...)` helpers are accurately recognized with zero false positives.

### Vulnerable vs. Safe

=== "Vulnerable"

    ```solidity
    contract VulnerableICMPartialOriginCheck is TeleporterRegistryApp {
        bytes32 public immutable trustedChainID;
        mapping(address => uint256) public minted;

        function _receiveTeleporterMessage(
            bytes32 sourceBlockchainID,
            address, // BUG: originSenderAddress is never checked!
            bytes calldata message
        ) internal override {
            require(sourceBlockchainID == trustedChainID, "Untrusted chain");
            (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
            minted[recipient] += amount;
        }
    }
    ```

=== "Safe (Mapping Allowlist)"

    ```solidity
    contract SafeICMOriginMapping is TeleporterRegistryApp {
        mapping(bytes32 => address) public trustedRemotes;
        mapping(address => uint256) public minted;

        function _receiveTeleporterMessage(
            bytes32 sourceBlockchainID,
            address originSenderAddress,
            bytes calldata message
        ) internal override {
            address expected = trustedRemotes[sourceBlockchainID];
            require(expected != address(0) && expected == originSenderAddress, "Untrusted origin");
            (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
            minted[recipient] += amount;
        }
    }
    ```

# Warp & Subnet-EVM Precompile Detectors

Avalanche Subnet-EVM and Coreth expose reserved stateful precompiles under the `0x0200...` address range:

| Precompile | Fixed Address | Role |
| :--- | :--- | :--- |
| `ContractDeployerAllowList` | `0x0200000000000000000000000000000000000000` | Controls contract deployment allowlist |
| `NativeMinter` | `0x0200000000000000000000000000000000000001` | Mints native gas tokens on custom Avalanche L1s |
| `TxAllowList` | `0x0200000000000000000000000000000000000002` | Restricts transaction submission on custom L1s |
| `FeeManager` | `0x0200000000000000000000000000000000000003` | Dynamically updates L1 gas fee configuration |
| `RewardManager` | `0x0200000000000000000000000000000000000004` | Routes or burns transaction fee rewards |
| `WarpMessenger` | `0x0200000000000000000000000000000000000005` | Native Avalanche Warp Messaging (AWM) primitive |

---

## `avax-warp-unchecked-verified-msg`

* **Impact:** High
* **Confidence:** High

### Description

Calls to `IWarpMessenger` (`0x0200000000000000000000000000000000000005`) via `getVerifiedWarpMessage(uint32)` or `getVerifiedWarpBlockHash(uint32)` return `(data, bool valid)`. When no verified Warp predicate exists at `index`, the precompile **does not revert** — it returns a zero-initialized struct with `valid == false`.

`avax-warp-unchecked-verified-msg` flags any caller that:

1. Discards the `valid` boolean (e.g., `(WarpMessage memory m, ) = WARP.getVerifiedWarpMessage(0)`),
2. Unpacks `valid` without gating execution on it, or
3. Mutates state without checking `sourceChainID` (and `originSenderAddress` for Warp messages).

### Vulnerable vs. Safe

=== "Vulnerable"

    ```solidity
    IWarpMessenger constant WARP =
        IWarpMessenger(0x0200000000000000000000000000000000000005);

    function consume(uint32 index) external {
        // BUG: `valid` is discarded — returns empty struct if no Warp message is attached!
        (WarpMessage memory warpMsg, ) = WARP.getVerifiedWarpMessage(index);
        lastPayload = warpMsg.payload;
    }
    ```

=== "Safe"

    ```solidity
    function consume(uint32 index) external {
        (WarpMessage memory warpMsg, bool valid) = WARP.getVerifiedWarpMessage(index);
        require(valid, "Invalid warp message");
        require(warpMsg.sourceChainID == trustedChainID, "Untrusted chain");
        require(warpMsg.originSenderAddress == trustedSender, "Untrusted sender");
        // Track message hash to prevent replay
        bytes32 msgHash = keccak256(
            abi.encode(warpMsg.sourceChainID, warpMsg.originSenderAddress, warpMsg.payload)
        );
        require(!processed[msgHash], "Already processed");
        processed[msgHash] = true;
        lastPayload = warpMsg.payload;
    }
    ```

---

## `avax-precompile-unprotected-admin`

* **Impact:** High
* **Confidence:** High

### Description

Because Subnet-EVM stateful precompiles authenticate `msg.sender` as the calling contract address, any contract granted an `Enabled`, `Manager`, or `Admin` role on `0x0200...0000`–`0x0200...0004` acts as a privileged chain-level proxy.

`avax-precompile-unprotected-admin` traces all external/public entrypoints **and transitive internal helpers** for unprotected invocations of:

* `mintNativeCoin`
* `setAdmin`, `setManager`, `setEnabled`, `setNone`
* `setFeeConfig`
* `setRewardAddress`, `allowFeeRecipients`, `disableRewards`
* Non-`staticcall` low-level calls to `0x0200...0000`–`0x0200...0004`

### Vulnerable vs. Safe

=== "Vulnerable"

    ```solidity
    contract VulnerableGasFaucet {
        INativeMinter public constant NATIVE_MINTER =
            INativeMinter(0x0200000000000000000000000000000000000001);

        function mintGas(address recipient, uint256 amount) external {
            _mintInternal(recipient, amount); // BUG: anyone can mint unlimited native gas!
        }

        function _mintInternal(address recipient, uint256 amount) internal {
            NATIVE_MINTER.mintNativeCoin(recipient, amount);
        }
    }
    ```

=== "Safe"

    ```solidity
    contract SafePrecompileGovernor {
        INativeMinter public constant NATIVE_MINTER =
            INativeMinter(0x0200000000000000000000000000000000000001);
        address public owner;

        modifier onlyOwner() {
            require(msg.sender == owner, "Not owner");
            _;
        }

        function mintGas(address recipient, uint256 amount) external onlyOwner {
            NATIVE_MINTER.mintNativeCoin(recipient, amount);
        }
    }
    ```

# Granite `ACP-204` (`P256Verify`) Detector

Avalanche's **Granite upgrade** activated **ACP-204** (aligned with Ethereum's EIP-7951) on C-Chain Mainnet in November 2025, adding native `secp256r1` (NIST P-256) ECDSA signature verification at address:

```text
0x0000000000000000000000000000000000000100
```

This cuts on-chain passkey / WebAuthn / Apple Secure Enclave / Android Keystore signature verification gas costs by ~50–100x, but introduces two dangerous integration traps.

---

## `avax-p256-malleability-or-return`

* **Impact:** High
* **Confidence:** High

### Description

Flags direct Solidity `staticcall` or inline-assembly calls to `0x0100` (`256`) exhibiting either of these critical flaws:

1. **Empty returndata bypass:** On an invalid signature, `P256Verify` **does not revert** — `staticcall` succeeds (`ok == true`) and returns **0 bytes**. Checking only `ok` accepts completely forged passkey signatures. Callers must check `ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1`.
2. **secp256r1 signature malleability (`s > N/2`):** Per FIPS 186-5 and EIP-7951 / ACP-204, the precompile accepts both `(r, s)` and `(r, N - s)`. Replay-sensitive smart accounts and signature verifiers must reject high-`s` signatures (`s > N/2`):

```text
N     = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
N / 2 = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8
```

### Vulnerable vs. Safe

=== "Vulnerable (Forged Signatures Accepted)"

    ```solidity
    contract VulnerableP256OnlyChecksSuccess {
        address public constant P256_VERIFIER = address(0x100);

        function verifyPasskey(
            bytes32 messageHash,
            uint256 r,
            uint256 s,
            uint256 qx,
            uint256 qy
        ) external view returns (bool) {
            // CRITICAL BUG: P256Verify returns (ok=true, ret="") on INVALID signatures!
            (bool ok, ) = P256_VERIFIER.staticcall(abi.encode(messageHash, r, s, qx, qy));
            return ok;
        }
    }
    ```

=== "Vulnerable (Malleable High-s)"

    ```solidity
    contract VulnerableP256Malleable {
        address public constant P256_VERIFIER = address(0x100);

        function verifyPasskey(
            bytes32 messageHash,
            uint256 r,
            uint256 s,
            uint256 qx,
            uint256 qy
        ) external view returns (bool) {
            // BUG: Missing `if (s > P256_N_DIV_2) return false;` check!
            (bool ok, bytes memory ret) =
                P256_VERIFIER.staticcall(abi.encode(messageHash, r, s, qx, qy));
            return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
        }
    }
    ```

=== "Safe (Low-s + Exact 32-Byte Check)"

    ```solidity
    contract SafeP256Verifier {
        address public constant P256_VERIFIER = address(0x100);
        uint256 public constant P256_N_DIV_2 =
            0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;

        function verifyPasskey(
            bytes32 messageHash,
            uint256 r,
            uint256 s,
            uint256 qx,
            uint256 qy
        ) external view returns (bool) {
            if (s > P256_N_DIV_2) {
                return false;
            }
            (bool ok, bytes memory ret) =
                P256_VERIFIER.staticcall(abi.encode(messageHash, r, s, qx, qy));
            if (!ok || ret.length != 32) {
                return false;
            }
            return abi.decode(ret, (uint256)) == 1;
        }
    }
    ```

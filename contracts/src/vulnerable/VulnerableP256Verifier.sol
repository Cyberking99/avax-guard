// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Vulnerable ACP-204 verifier: discards staticcall returndata and checks only `ok`.
/// On invalid signatures, P256Verify (0x100) returns empty bytes with `ok == true`!
contract VulnerableP256OnlyChecksSuccess {
    address public constant P256_VERIFIER = address(0x100);

    function verifyPasskey(
        bytes32 messageHash,
        uint256 r,
        uint256 s,
        uint256 qx,
        uint256 qy
    ) external view returns (bool) {
        (bool ok, ) = P256_VERIFIER.staticcall(abi.encode(messageHash, r, s, qx, qy));
        return ok;
    }
}

/// @notice Vulnerable ACP-204 verifier: checks returndata properly, but omits `s <= N/2`,
/// allowing malleable secp256r1 signatures (r, N - s).
contract VulnerableP256Malleable {
    address public constant P256_VERIFIER = address(0x100);

    function verifyPasskey(
        bytes32 messageHash,
        uint256 r,
        uint256 s,
        uint256 qx,
        uint256 qy
    ) external view returns (bool) {
        (bool ok, bytes memory ret) =
            P256_VERIFIER.staticcall(abi.encode(messageHash, r, s, qx, qy));
        if (!ok || ret.length != 32) {
            return false;
        }
        return abi.decode(ret, (uint256)) == 1;
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Safe ACP-204 verifier enforcing low-s (s <= N/2) and exact 32-byte `1` returndata.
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

/// @notice Safe ACP-204 verifier using curve order N >> 1 helper check.
contract SafeP256VerifierShift {
    address public constant P256_VERIFIER = address(0x0000000000000000000000000000000000000100);
    uint256 public constant P256_ORDER =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;

    function verifyPasskey(
        bytes32 messageHash,
        uint256 r,
        uint256 s,
        uint256 qx,
        uint256 qy
    ) external view returns (bool) {
        require(s <= P256_ORDER >> 1, "Malleable P-256 signature");
        (bool ok, bytes memory ret) =
            P256_VERIFIER.staticcall(abi.encode(messageHash, r, s, qx, qy));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }
}
